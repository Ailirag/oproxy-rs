use crate::config::{AppConfig, ServerConfig};
use crate::dispatcher::RouteDispatcher;
use crate::observability::MetricsRegistry;
use crate::protocol::{
    build_call_exception, AsyncPeekRead, BodyFraming, Frame, FrameReader, FramedBody,
    ECHO_PROBE_EXACT,
};
use crate::types::{UpstreamTarget, ValidationOutcome};
use crate::validators::RuleEngine;
use crate::xml_parser::{extract_request_context_cancellable, XmlPreambleOutcome};
use std::io::{self, Seek as _, SeekFrom};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_SPOOL_TASKS: AtomicUsize = AtomicUsize::new(0);

struct SpoolTaskGuard;

impl SpoolTaskGuard {
    fn enter() -> Self {
        ACTIVE_SPOOL_TASKS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for SpoolTaskGuard {
    fn drop(&mut self) {
        ACTIVE_SPOOL_TASKS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Returns total active detached `spawn_blocking` / spool tasks (XML parser + spool I/O).
pub fn active_detached_tasks() -> usize {
    crate::xml_parser::active_parser_tasks()
        + crate::protocol::active_spool_write_tasks()
        + ACTIVE_SPOOL_TASKS.load(Ordering::SeqCst)
}

static PENDING_SPOOL_RESERVES: AtomicUsize = AtomicUsize::new(0);

/// Returns number of requests currently awaiting spool quota in `reserve_spool_bytes`.
pub fn pending_spool_reserve_count() -> usize {
    PENDING_SPOOL_RESERVES.load(Ordering::SeqCst)
}

struct PendingCounterGuard<'a>(Option<&'a AtomicUsize>);

impl<'a> PendingCounterGuard<'a> {
    fn enter(counter: Option<&'a AtomicUsize>) -> Self {
        if let Some(c) = counter {
            c.fetch_add(1, Ordering::SeqCst);
        }
        Self(counter)
    }
}

impl Drop for PendingCounterGuard<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.0 {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

const HELLO: [u8; 5] = [0x53, 0xF5, 0xC6, 0x1A, 0x7B];
const PING: [u8; 4] = [0x21, 0x47, 0x54, 0xB3];
const END_MARKER: [u8; 4] = [0x66, 0x53, 0xB2, 0xA6];

const VALIDATED_METHODS: [&str; 2] = ["DevDepot_commitObjects", "DevDepot_changeVersion"];

pub struct ResourceQuotas {
    ram_semaphore: Arc<Semaphore>,
    spool_semaphore: Arc<Semaphore>,
    quota_wait_timeout: Duration,
    ram_unit_bytes: usize,
    spool_unit_bytes: usize,
    ram_quantum_units: usize,
    spool_quantum_units: usize,
}

pub struct QuotaPermit {
    _permits: Vec<OwnedSemaphorePermit>,
    reserved_bytes: usize,
    consumed_bytes: usize,
}

impl QuotaPermit {
    fn empty() -> Self {
        Self {
            _permits: Vec::new(),
            reserved_bytes: 0,
            consumed_bytes: 0,
        }
    }
}

pub struct TempSpoolGuard {
    pub file: tempfile::NamedTempFile,
    _spool_permit: QuotaPermit,
}

impl ResourceQuotas {
    pub fn new(
        max_ram_bytes: usize,
        max_spool_bytes: usize,
        quota_wait_timeout: Duration,
    ) -> Self {
        let ram_unit_bytes = if max_ram_bytes >= 1024 { 1024 } else { 1 };
        let spool_unit_bytes = if max_spool_bytes >= 1024 { 1024 } else { 1 };

        // Use 1 MiB allocation quanta when total budget is >= 64 MiB (SPEC §4.3);
        // use 1 KiB units for smaller test budgets so small allocations don't starve peers.
        let ram_quantum_units = if max_ram_bytes >= 64 * 1024 * 1024 {
            1024
        } else {
            1
        };
        let spool_quantum_units = if max_spool_bytes >= 64 * 1024 * 1024 {
            1024
        } else {
            1
        };

        let ram_permits = (max_ram_bytes / ram_unit_bytes).min(Semaphore::MAX_PERMITS);
        let spool_permits = (max_spool_bytes / spool_unit_bytes).min(Semaphore::MAX_PERMITS);

        Self {
            ram_semaphore: Arc::new(Semaphore::new(ram_permits)),
            spool_semaphore: Arc::new(Semaphore::new(spool_permits)),
            quota_wait_timeout,
            ram_unit_bytes,
            spool_unit_bytes,
            ram_quantum_units,
            spool_quantum_units,
        }
    }

    pub async fn acquire_ram(
        &self,
        bytes: usize,
        cancel: &CancellationToken,
    ) -> io::Result<QuotaPermit> {
        let mut permit = QuotaPermit::empty();
        self.reserve_ram_bytes(&mut permit, bytes, cancel).await?;
        Ok(permit)
    }

    pub async fn reserve_ram_bytes(
        &self,
        permit: &mut QuotaPermit,
        bytes: usize,
        cancel: &CancellationToken,
    ) -> io::Result<()> {
        reserve_quota(
            &self.ram_semaphore,
            self.ram_unit_bytes,
            self.ram_quantum_units,
            self.quota_wait_timeout,
            permit,
            bytes,
            cancel,
            None,
        )
        .await
    }

    pub async fn create_spool(
        &self,
        temp_dir: &Path,
        cancel: &CancellationToken,
    ) -> io::Result<TempSpoolGuard> {
        if cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        struct CreatedSpool {
            // `file` is declared before `_task_guard` so that on cancellation prior to
            // polling the JoinHandle, the NamedTempFile is closed/removed before the
            // active detached task counter is decremented (M-14).
            file: tempfile::NamedTempFile,
            _task_guard: SpoolTaskGuard,
        }

        let dir = temp_dir.to_path_buf();
        let task_guard = SpoolTaskGuard::enter();
        let created = tokio::task::spawn_blocking(move || -> io::Result<CreatedSpool> {
            std::fs::create_dir_all(&dir)?;
            // Create under `.oproxy-creating-<pid>-<rand>.tmp`, acquire the exclusive lock first,
            // then atomically rename via `persist_noclobber` to `oproxy-spool-<pid>-<rand>.tmp`
            // so `cleanup_orphaned_spool_files` never observes an unlocked spool filename (m-15, m-21).
            let pid = std::process::id();
            let creating_prefix = format!(".oproxy-creating-{pid}-");
            let creating = tempfile::Builder::new()
                .prefix(&creating_prefix)
                .suffix(".tmp")
                .tempfile_in(&dir)?;
            creating.as_file().try_lock().map_err(|e| {
                io::Error::other(format!("failed to lock spool file: {e}"))
            })?;
            let rand_suffix = creating
                .path()
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix(&creating_prefix))
                .ok_or_else(|| io::Error::other("unexpected temporary spool file name"))?;
            let final_path = dir.join(format!("oproxy-spool-{pid}-{rand_suffix}"));
            let persisted = creating
                .persist_noclobber(&final_path)
                .map_err(|e| e.error)?;
            let temp_path = match tempfile::TempPath::try_from_path(&final_path) {
                Ok(tp) => tp,
                Err(e) => {
                    drop(persisted);
                    let _ = std::fs::remove_file(&final_path);
                    return Err(e);
                }
            };
            let file = tempfile::NamedTempFile::from_parts(persisted, temp_path);
            Ok(CreatedSpool {
                file,
                _task_guard: task_guard,
            })
        })
        .await
        .map_err(|e| io::Error::other(format!("create_spool task failed: {e}")))??;
        let CreatedSpool { file, _task_guard } = created;
        Ok(TempSpoolGuard {
            file,
            _spool_permit: QuotaPermit::empty(),
        })
    }

    pub async fn reserve_spool_bytes(
        &self,
        guard: &mut TempSpoolGuard,
        bytes: usize,
        cancel: &CancellationToken,
    ) -> io::Result<()> {
        reserve_quota(
            &self.spool_semaphore,
            self.spool_unit_bytes,
            self.spool_quantum_units,
            self.quota_wait_timeout,
            &mut guard._spool_permit,
            bytes,
            cancel,
            Some(&PENDING_SPOOL_RESERVES),
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn reserve_quota(
    semaphore: &Arc<Semaphore>,
    unit_bytes: usize,
    quantum_units: usize,
    wait_timeout: Duration,
    permit: &mut QuotaPermit,
    bytes: usize,
    cancel: &CancellationToken,
    pending_counter: Option<&AtomicUsize>,
) -> io::Result<()> {
    if bytes == 0 {
        return Ok(());
    }
    let target = permit.consumed_bytes.saturating_add(bytes);
    if target <= permit.reserved_bytes {
        permit.consumed_bytes = target;
        return Ok(());
    }
    let deficit = target - permit.reserved_bytes;
    let raw_units = deficit.div_ceil(unit_bytes);
    let rounded_units = if quantum_units > 1 {
        raw_units.div_ceil(quantum_units) * quantum_units
    } else {
        raw_units
    };
    let units_u32 = u32::try_from(rounded_units).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "quota request overflows u32")
    })?;

    let sem = semaphore.clone();
    let _pending_guard = PendingCounterGuard::enter(pending_counter);
    let acquired = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "quota wait cancelled"));
        }
        _ = tokio::time::sleep(wait_timeout) => {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "quota wait timeout"));
        }
        res = sem.acquire_many_owned(units_u32) => {
            res.map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "quota semaphore closed"))?
        }
    };

    permit._permits.push(acquired);
    permit.reserved_bytes = permit
        .reserved_bytes
        .saturating_add(rounded_units.saturating_mul(unit_bytes));
    permit.consumed_bytes = target;
    Ok(())
}

pub fn cleanup_orphaned_spool_files(temp_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(temp_dir) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(rest) = name
            .strip_prefix("oproxy-spool-")
            .or_else(|| name.strip_prefix(".oproxy-creating-"))
        else {
            continue;
        };
        if !rest.ends_with(".tmp") {
            continue;
        }
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid || is_process_alive(pid) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        // Verify exclusive OS ownership lock can be acquired before removing (safe under Linux hidepid=2).
        let probe_file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).write(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE so remove_file succeeds while locked.
                opts.share_mode(0x1 | 0x2 | 0x4);
            }
            let Ok(f) = opts.open(&path) else {
                continue;
            };
            f
        };
        if probe_file.try_lock().is_err() {
            continue;
        }
        // Remove while probe_file is still open and locked (eliminates drop-before-remove window).
        match std::fs::remove_file(&path) {
            Ok(()) => tracing::info!(path = %path.display(), pid, "removed orphaned spool file"),
            Err(err) => tracing::warn!(path = %path.display(), pid, error = %err, "failed to remove orphaned spool file"),
        }
        drop(probe_file);
    }
}

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    #[cfg(windows)]
    {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        const ERROR_INVALID_PARAMETER: u32 = 87;
        extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
            fn CloseHandle(handle: isize) -> i32;
            fn GetLastError() -> u32;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle == 0 {
                // Only treat as positively dead when Windows reports ERROR_INVALID_PARAMETER (nonexistent PID).
                // On ERROR_ACCESS_DENIED (e.g. another service account) or other errors, treat as alive.
                return GetLastError() != ERROR_INVALID_PARAMETER;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            CloseHandle(handle);
            ok == 0 || exit_code == STILL_ACTIVE
        }
    }
    #[cfg(not(windows))]
    {
        let proc_root = std::path::Path::new("/proc");
        if !proc_root.exists() {
            return true;
        }
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
}

pub struct ShutdownTokens {
    pub intake_cancel: CancellationToken,
    pub session_cancel: CancellationToken,
}

#[derive(Clone, Default)]
pub struct ListenerHooks {
    pub metrics: Option<Arc<MetricsRegistry>>,
    pub active_sessions: Option<Arc<AtomicUsize>>,
    pub session_notify: Option<Arc<Notify>>,
}

struct SessionCountGuard {
    active_sessions: Option<Arc<AtomicUsize>>,
    session_notify: Option<Arc<Notify>>,
}

impl SessionCountGuard {
    fn new(
        active_sessions: Option<Arc<AtomicUsize>>,
        session_notify: Option<Arc<Notify>>,
    ) -> Self {
        if let Some(ref counter) = active_sessions {
            counter.fetch_add(1, Ordering::SeqCst);
        }
        Self {
            active_sessions,
            session_notify,
        }
    }
}

impl Drop for SessionCountGuard {
    fn drop(&mut self) {
        if let Some(ref counter) = self.active_sessions {
            counter.fetch_sub(1, Ordering::SeqCst);
        }
        if let Some(ref notify) = self.session_notify {
            notify.notify_waiters();
        }
    }
}

pub async fn run_listener(
    listener: TcpListener,
    config: Arc<AppConfig>,
    dispatcher: Arc<dyn RouteDispatcher>,
    rules: Arc<RuleEngine>,
    quotas: Arc<ResourceQuotas>,
    shutdown: ShutdownTokens,
) -> io::Result<()> {
    run_listener_with_hooks(
        listener,
        config,
        dispatcher,
        rules,
        quotas,
        shutdown,
        ListenerHooks::default(),
    )
    .await
}

pub async fn run_listener_with_metrics(
    listener: TcpListener,
    config: Arc<AppConfig>,
    dispatcher: Arc<dyn RouteDispatcher>,
    rules: Arc<RuleEngine>,
    quotas: Arc<ResourceQuotas>,
    shutdown: ShutdownTokens,
    metrics: Option<Arc<MetricsRegistry>>,
) -> io::Result<()> {
    run_listener_with_hooks(
        listener,
        config,
        dispatcher,
        rules,
        quotas,
        shutdown,
        ListenerHooks {
            metrics,
            active_sessions: None,
            session_notify: None,
        },
    )
    .await
}

pub async fn run_listener_with_hooks(
    listener: TcpListener,
    config: Arc<AppConfig>,
    dispatcher: Arc<dyn RouteDispatcher>,
    rules: Arc<RuleEngine>,
    quotas: Arc<ResourceQuotas>,
    shutdown: ShutdownTokens,
    hooks: ListenerHooks,
) -> io::Result<()> {
    let _ = std::fs::create_dir_all(&config.server.temp_dir);
    let max_conns = config.server.max_connections.clamp(1, Semaphore::MAX_PERMITS);
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            biased;
            _ = shutdown.intake_cancel.cancelled() => break,
            res = conn_sem.clone().acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let accept_res = tokio::select! {
            biased;
            _ = shutdown.intake_cancel.cancelled() => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };

        match accept_res {
            Ok((stream, _peer_addr)) => {
                let cfg = config.clone();
                let disp = dispatcher.clone();
                let rls = rules.clone();
                let qts = quotas.clone();
                let sc = shutdown.session_cancel.clone();
                let met = hooks.metrics.clone();
                let sess_guard = SessionCountGuard::new(
                    hooks.active_sessions.clone(),
                    hooks.session_notify.clone(),
                );
                tasks.spawn(async move {
                    let _conn_permit = permit;
                    let _sess_guard = sess_guard;
                    handle_session_with_metrics(stream, cfg, disp, rls, qts, sc, met).await;
                });
            }
            Err(err) => {
                drop(permit);
                tracing::warn!(error = %err, "TCP accept failed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    while tasks.join_next().await.is_some() {}
    Ok(())
}

struct ClientReadHalf {
    stream: Arc<TcpStream>,
    epoch: Instant,
    read_seq: AtomicU64,
    last_read_ms: AtomicU64,
    read_notify: Arc<Notify>,
}

impl ClientReadHalf {
    fn new(stream: Arc<TcpStream>) -> Self {
        Self {
            stream,
            epoch: Instant::now(),
            read_seq: AtomicU64::new(0),
            last_read_ms: AtomicU64::new(0),
            read_notify: Arc::new(Notify::new()),
        }
    }

    fn stream(&self) -> &TcpStream {
        &self.stream
    }

    fn read_seq(&self) -> u64 {
        self.read_seq.load(Ordering::Relaxed)
    }

    fn last_read_instant(&self) -> Instant {
        self.epoch + Duration::from_millis(self.last_read_ms.load(Ordering::Relaxed))
    }
}

impl AsyncRead for ClientReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.stream.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => match self.stream.try_read(buf.initialize_unfilled()) {
                    Ok(n) => {
                        if n > 0 {
                            let ms = self.epoch.elapsed().as_millis() as u64;
                            self.last_read_ms.store(ms, Ordering::Relaxed);
                            self.read_seq.fetch_add(1, Ordering::Relaxed);
                            self.read_notify.notify_waiters();
                        }
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                },
            }
        }
    }
}

impl AsyncPeekRead for ClientReadHalf {
    fn poll_peek_eof(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut byte = [0u8; 1];
        let mut rb = ReadBuf::new(&mut byte);
        match self.stream.poll_peek(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(true)),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(false)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

struct ClientWriteHalf(Arc<TcpStream>);

impl ClientWriteHalf {
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            self.0.writable().await?;
            match self.0.try_write(&data[offset..]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "client write zero")),
                Ok(n) => offset += n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl tokio::io::AsyncWrite for ClientWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.0.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => match self.0.try_write(buf) {
                    Ok(n) => return Poll::Ready(Ok(n)),
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                },
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct UpstreamReadHalf {
    inner: OwnedReadHalf,
    epoch: Instant,
    last_read_ms: Arc<AtomicU64>,
    read_notify: Arc<Notify>,
}

impl UpstreamReadHalf {
    fn new(inner: OwnedReadHalf) -> Self {
        Self {
            inner,
            epoch: Instant::now(),
            last_read_ms: Arc::new(AtomicU64::new(0)),
            read_notify: Arc::new(Notify::new()),
        }
    }
}

impl AsyncRead for UpstreamReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            if buf.filled().len() > before {
                let ms = self.epoch.elapsed().as_millis() as u64;
                self.last_read_ms.store(ms, Ordering::Relaxed);
                self.read_notify.notify_waiters();
            }
        }
        res
    }
}

struct UpstreamConn {
    target: UpstreamTarget,
    reader: FrameReader<UpstreamReadHalf>,
    writer: OwnedWriteHalf,
    last_used: Instant,
}

/// Counts bytes written and records the last write error separately from reader errors.
struct TrackedWriter<'a, W> {
    inner: &'a mut W,
    bytes_written: u64,
    write_error: Option<io::Error>,
    in_write: bool,
}

impl<'a, W> TrackedWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            bytes_written: 0,
            write_error: None,
            in_write: false,
        }
    }
}

impl<'a, W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TrackedWriter<'a, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.in_write = true;
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        match res {
            Poll::Ready(Ok(n)) => {
                self.in_write = false;
                self.bytes_written = self.bytes_written.saturating_add(n as u64);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.in_write = false;
                let cloned = io::Error::new(e.kind(), e.to_string());
                self.write_error = Some(cloned);
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.in_write = true;
        let res = Pin::new(&mut *self.inner).poll_flush(cx);
        match res {
            Poll::Ready(Ok(())) => {
                self.in_write = false;
            }
            Poll::Ready(Err(ref e)) => {
                self.in_write = false;
                self.write_error = Some(io::Error::new(e.kind(), e.to_string()));
            }
            Poll::Pending => {}
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct ConnectionMetricGuard {
    metrics: Arc<MetricsRegistry>,
}

impl ConnectionMetricGuard {
    fn new(metrics: Arc<MetricsRegistry>) -> Self {
        metrics.inc_connections_active();
        Self { metrics }
    }
}

impl Drop for ConnectionMetricGuard {
    fn drop(&mut self) {
        self.metrics.dec_connections_active();
    }
}

fn record_req_metrics(
    metrics: Option<&Arc<MetricsRegistry>>,
    method: &str,
    verdict: &str,
    upstream: &str,
    started: Instant,
) {
    if let Some(m) = metrics {
        m.record_request(method, verdict, upstream);
        m.observe_request_duration(method, started.elapsed().as_secs_f64());
    }
}

fn record_up_err(metrics: Option<&Arc<MetricsRegistry>>, upstream: &str, kind: &str) {
    if let Some(m) = metrics {
        m.record_upstream_error(upstream, kind);
    }
}

pub async fn handle_session(
    stream: TcpStream,
    config: Arc<AppConfig>,
    dispatcher: Arc<dyn RouteDispatcher>,
    rules: Arc<RuleEngine>,
    quotas: Arc<ResourceQuotas>,
    session_cancel: CancellationToken,
) {
    handle_session_with_metrics(stream, config, dispatcher, rules, quotas, session_cancel, None)
        .await;
}

pub async fn handle_session_with_metrics(
    stream: TcpStream,
    config: Arc<AppConfig>,
    dispatcher: Arc<dyn RouteDispatcher>,
    rules: Arc<RuleEngine>,
    quotas: Arc<ResourceQuotas>,
    session_cancel: CancellationToken,
    metrics: Option<Arc<MetricsRegistry>>,
) {
    let _conn_guard = metrics.as_ref().map(|m| ConnectionMetricGuard::new(m.clone()));
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let client_addr = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let _ = stream.set_nodelay(true);
    let srv = &config.server;
    let connect_timeout = Duration::from_millis(srv.connect_timeout_ms.max(1));
    let read_timeout = Duration::from_millis(srv.read_timeout_ms.max(1));
    let upstream_read_timeout = Duration::from_millis(srv.upstream_read_timeout_ms.max(1));
    let write_timeout = Duration::from_millis(srv.write_timeout_ms.max(1));
    let idle_timeout = Duration::from_millis(srv.idle_timeout_ms.max(1));
    let storage_idle_timeout = Duration::from_millis(srv.storage_idle_timeout_ms.max(1));
    let probe_interval = Duration::from_millis(srv.client_probe_interval_ms.max(1));
    let half_close_grace = Duration::from_millis(srv.half_close_grace_ms.max(1));

    let shared_stream = Arc::new(stream);
    let client_read_half = ClientReadHalf::new(shared_stream.clone());
    let mut client_write = ClientWriteHalf(shared_stream);
    if write_with_timeout(&mut client_write, &HELLO, write_timeout, &session_cancel)
        .await
        .is_err()
    {
        return;
    }

    let mut client_reader = FrameReader::new(client_read_half, srv.max_header_bytes).enable_peek();
    let mut selected_target: Option<UpstreamTarget> = None;
    let mut upstream: Option<UpstreamConn> = None;
    let mut pending_control_frames: Vec<bytes::Bytes> = Vec::new();
    let mut pending_control_bytes: usize = 0;
    let mut req_seq: u64 = 0;

    loop {
        if let Some(ref u) = upstream {
            if u.last_used.elapsed() >= storage_idle_timeout {
                upstream = None;
            }
        }

        let next_frame = match wait_next_client_frame(
            &mut client_reader,
            &mut client_write,
            &mut upstream,
            idle_timeout,
            read_timeout,
            probe_interval,
            storage_idle_timeout,
            write_timeout,
            &session_cancel,
        )
        .await
        {
            Ok(Some(f)) => f,
            Ok(None) => break, // clean EOF or idle timeout / cancelled
        Err(err) => {
                req_seq += 1;
                let req_id = format!("req-{conn_id}-{req_seq}");
                tracing::warn!(
                    conn_id,
                    req_id = %req_id,
                    client_addr = %client_addr,
                    verdict = "error",
                    duration_ms = 0u64,
                    error = %err,
                    "client frame header error"
                );
                if err.kind() == io::ErrorKind::InvalidData {
                    let _ = send_call_exception(
                        &mut client_write,
                        &format!("Ошибка протокола запроса: {err}"),
                        write_timeout,
                        &session_cancel,
                    )
                    .await;
                }
                break;
            }
        };

        match next_frame {
            Frame::Ping => {
                if let Some(ref mut u) = upstream {
                    if u.last_used.elapsed() >= storage_idle_timeout
                        || write_upstream_with_timeout(&mut u.writer, &PING, write_timeout, &session_cancel)
                            .await
                            .is_err()
                    {
                        upstream = None;
                    } else {
                        u.last_used = Instant::now();
                    }
                }
            }
            Frame::EchoProbe(payload) => {
                if payload != ECHO_PROBE_EXACT {
                    tracing::debug!(
                        conn_id,
                        client_addr = %client_addr,
                        method = "session_prefix",
                        "forwarding one-way 224855B5 session prefix"
                    );
                    queue_or_forward_control(
                        &mut upstream,
                        &mut pending_control_frames,
                        &mut pending_control_bytes,
                        bytes::Bytes::copy_from_slice(&payload),
                        storage_idle_timeout,
                        write_timeout,
                        &session_cancel,
                    )
                    .await;
                    continue;
                }
                let req_start = Instant::now();
                req_seq += 1;
                let req_id = format!("req-{conn_id}-{req_seq}");
                let target = match dispatcher.resolve(None, selected_target.as_ref()) {
                    Ok(t) => t,
                    Err(_) => {
                        // Before any versioned request under `unknown_version_policy = "reject"`,
                        // echo locally (analogous to pre-route PING) so keepalive probes succeed.
                        if write_with_timeout(
                            &mut client_write,
                            &payload,
                            write_timeout,
                            &session_cancel,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        record_req_metrics(metrics.as_ref(), "other", "allow", "local", req_start);
                        tracing::info!(
                            conn_id,
                            req_id = %req_id,
                            client_addr = %client_addr,
                            method = "echo_probe",
                            verdict = "allow",
                            duration_ms = req_start.elapsed().as_millis() as u64,
                            "echo probe handled locally before route selection"
                        );
                        continue;
                    }
                };

                let need_reconnect = match &upstream {
                    Some(u) => {
                        u.target.addr != target.addr || u.last_used.elapsed() >= storage_idle_timeout
                    }
                    None => true,
                };
                if need_reconnect {
                    drop(upstream.take());
                    match connect_upstream(
                        &target,
                        connect_timeout,
                        read_timeout,
                        srv.max_header_bytes,
                        &session_cancel,
                    )
                    .await
                    {
                        Ok(u) => upstream = Some(u),
                        Err(e) => {
                            let up_s = target.addr.to_string();
                            record_up_err(metrics.as_ref(), &up_s, "connect");
                            record_req_metrics(
                                metrics.as_ref(),
                                "other",
                                "error",
                                &up_s,
                                req_start,
                            );
                            tracing::warn!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                upstream = %up_s,
                                method = "echo_probe",
                                verdict = "error",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                error = %e,
                                "upstream connect failed for echo probe"
                            );
                            break;
                        }
                    }
                }
                let u = upstream.as_mut().expect("upstream connected");

                let mut probe_flushed_bytes = 0u64;
                if let Err(e) = flush_pending_control_frames(
                    &mut u.writer,
                    &mut pending_control_frames,
                    &mut pending_control_bytes,
                    write_timeout,
                    &session_cancel,
                    &mut probe_flushed_bytes,
                )
                .await
                {
                    record_req_metrics(metrics.as_ref(), "other", "error", &target.name, req_start);
                    tracing::warn!(
                        conn_id,
                        req_id = %req_id,
                        client_addr = %client_addr,
                        upstream = %target.addr,
                        method = "echo_probe",
                        verdict = "error",
                        duration_ms = req_start.elapsed().as_millis() as u64,
                        error = %e,
                        "upstream control frame flush failed for echo probe"
                    );
                    break;
                }

                if let Err(e) =
                    write_upstream_with_timeout(&mut u.writer, &payload, write_timeout, &session_cancel)
                        .await
                {
                    record_req_metrics(metrics.as_ref(), "other", "error", &target.name, req_start);
                    tracing::warn!(
                        conn_id,
                        req_id = %req_id,
                        client_addr = %client_addr,
                        upstream = %target.addr,
                        method = "echo_probe",
                        verdict = "error",
                        duration_ms = req_start.elapsed().as_millis() as u64,
                        error = %e,
                        "upstream write failed for echo probe"
                    );
                    break;
                }

                let mut probe_ok = false;
                loop {
                    let resp = tokio::select! {
                        biased;
                        _ = session_cancel.cancelled() => break,
                        res = u.reader.next_frame_with_timeout(read_timeout) => res,
                    };
                    match resp {
                        Ok(Some(Frame::Ping)) => {
                            if write_with_timeout(
                                &mut client_write,
                                &PING,
                                write_timeout,
                                &session_cancel,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Some(Frame::EchoProbe(echo))) => {
                            if write_with_timeout(
                                &mut client_write,
                                &echo,
                                write_timeout,
                                &session_cancel,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                            u.last_used = Instant::now();
                            probe_ok = true;
                            break;
                        }
                        Ok(_) | Err(_) => break,
                    }
                }

                if !probe_ok {
                    record_req_metrics(metrics.as_ref(), "other", "error", &target.name, req_start);
                    tracing::warn!(
                        conn_id,
                        req_id = %req_id,
                        client_addr = %client_addr,
                        upstream = %target.addr,
                        method = "echo_probe",
                        verdict = "error",
                        duration_ms = req_start.elapsed().as_millis() as u64,
                        "echo probe response failed"
                    );
                    break;
                }

                record_req_metrics(metrics.as_ref(), "other", "allow", &target.name, req_start);
                tracing::info!(
                    conn_id,
                    req_id = %req_id,
                    client_addr = %client_addr,
                    upstream = %target.addr,
                    method = "echo_probe",
                    verdict = "allow",
                    duration_ms = req_start.elapsed().as_millis() as u64,
                    "echo probe completed"
                );
            }
            Frame::Control(payload) => {
                queue_or_forward_control(
                    &mut upstream,
                    &mut pending_control_frames,
                    &mut pending_control_bytes,
                    payload,
                    storage_idle_timeout,
                    write_timeout,
                    &session_cancel,
                )
                .await;
            }
            Frame::MessageHeader {
                raw_header,
                framing,
            } => {
                let req_start = Instant::now();
                req_seq += 1;
                let req_id = format!("req-{conn_id}-{req_seq}");
                if let BodyFraming::BinaryLength(len) = framing {
                    if len > srv.max_request_body_bytes {
                        record_req_metrics(metrics.as_ref(), "opaque", "error", "none", req_start);
                        tracing::warn!(
                            conn_id,
                            req_id = %req_id,
                            client_addr = %client_addr,
                            method = "opaque",
                            verdict = "error",
                            duration_ms = req_start.elapsed().as_millis() as u64,
                            "binary request Content-Length exceeds max_request_body_bytes"
                        );
                        let _ = send_call_exception(
                            &mut client_write,
                            "Размер бинарного запроса превышает допустимый лимит.",
                            write_timeout,
                            &session_cancel,
                        )
                        .await;
                        break;
                    }
                }

                if framing == BodyFraming::XmlCandidate {
                    let preamble_res = tokio::select! {
                        biased;
                        _ = session_cancel.cancelled() => {
                            tracing::warn!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                method = "xml",
                                verdict = "error",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                "session cancelled while reading XML preamble"
                            );
                            break;
                        }
                        res = client_reader.read_preamble_with_timeout(srv.max_xml_preamble_bytes, read_timeout) => res,
                    };
                    let (preamble_bytes, outcome) = match preamble_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                method = "xml",
                                verdict = "error",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                error = %err,
                                "malformed XML preamble"
                            );
                            if err.kind() == io::ErrorKind::InvalidData {
                                let _ = send_call_exception(
                                    &mut client_write,
                                    &format!("Некорректный XML-запрос: {err}"),
                                    write_timeout,
                                    &session_cancel,
                                )
                                .await;
                            }
                            break;
                        }
                    };

                        let (preamble_meta, method, platform_version) = match &outcome {
                            XmlPreambleOutcome::Complete(meta) => {
                                (Some(meta), meta.method.clone(), meta.platform_version.clone())
                            }
                            XmlPreambleOutcome::NeedMoreBytes => (None, None, None),
                        };

                    let is_validated = method
                        .as_deref()
                        .is_some_and(|m| VALIDATED_METHODS.contains(&m));

                    if is_validated {
                        let method_label = method.as_deref().unwrap_or("unknown");
                        // Validated path: buffer full body -> extract RequestContext -> resolve -> validate -> Route Commit Point
                        let body_res = tokio::select! {
                            biased;
                            _ = session_cancel.cancelled() => {
                                record_req_metrics(metrics.as_ref(), method_label, "error", "none", req_start);
                                tracing::warn!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = platform_version.as_deref().unwrap_or(""),
                                    alias = preamble_meta.map(|m| m.alias.as_str()).unwrap_or(""),
                                    method = method_label,
                                    verdict = "error",
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    "session cancelled while buffering validated body"
                                );
                                break;
                            }
                            res = client_reader.buffer_body_with_timeout(
                                &preamble_bytes,
                                framing,
                                srv.max_request_body_bytes,
                                srv.max_memory_body_bytes,
                                &srv.temp_dir,
                                &quotas,
                                &session_cancel,
                                read_timeout,
                            ) => res,
                        };
                        let body = match body_res {
                            Ok(b) => Arc::new(b),
                            Err(err) => {
                                record_req_metrics(metrics.as_ref(), method_label, "error", "none", req_start);
                                tracing::warn!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = platform_version.as_deref().unwrap_or(""),
                                    alias = preamble_meta.map(|m| m.alias.as_str()).unwrap_or(""),
                                    method = method_label,
                                    verdict = "error",
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    error = %err,
                                    "failed to buffer validated request body"
                                );
                                if !matches!(
                                    err.kind(),
                                    io::ErrorKind::UnexpectedEof
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::Interrupted
                                ) {
                                    let _ = send_call_exception(
                                        &mut client_write,
                                        &format!("Запрос отклонён (код: {req_id}): превышен лимит или квота ресурсов."),
                                        write_timeout,
                                        &session_cancel,
                                    )
                                    .await;
                                }
                                break;
                            }
                        };

                        let ctx = match extract_request_context_cancellable(
                            Arc::clone(&body),
                            srv.max_xml_field_bytes,
                            srv.max_xml_depth,
                            &session_cancel,
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(err) => {
                                drop(body);
                                record_req_metrics(metrics.as_ref(), method_label, "error", "none", req_start);
                                tracing::warn!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = platform_version.as_deref().unwrap_or(""),
                                    alias = preamble_meta.map(|m| m.alias.as_str()).unwrap_or(""),
                                    method = method_label,
                                    verdict = "error",
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    error = %err,
                                    "failed to extract XML request context"
                                );
                                let _ = send_call_exception(
                                    &mut client_write,
                                    &format!("Ошибка разбора XML-запроса: {err}"),
                                    write_timeout,
                                    &session_cancel,
                                )
                                .await;
                                break;
                            }
                        };

                        // B-02: Verify preamble metadata agrees with full extracted RequestContext.
                        if let Some(meta) = preamble_meta {
                            if meta.raw_alias != ctx.raw_alias
                                || meta.alias != ctx.alias
                                || meta.method.as_deref() != Some(ctx.method.as_str())
                                || meta.platform_version != ctx.platform_version
                            {
                                drop(body);
                                record_req_metrics(metrics.as_ref(), method_label, "error", "none", req_start);
                                tracing::warn!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                    alias = %ctx.alias,
                                    method = method_label,
                                    verdict = "error",
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    "preamble metadata disagrees with extracted RequestContext"
                                );
                                let _ = send_call_exception(
                                    &mut client_write,
                                    &format!("Несогласованные метаданные XML-запроса (код: {req_id})."),
                                    write_timeout,
                                    &session_cancel,
                                )
                                .await;
                                break;
                            }
                        }

                        let candidate = match dispatcher.resolve(
                            ctx.platform_version.as_deref(),
                            selected_target.as_ref(),
                        ) {
                            Ok(t) => t,
                            Err(msg) => {
                                // SPEC §4.3 row 4: reject on validated POST keeps keep-alive open
                                drop(body);
                                record_req_metrics(metrics.as_ref(), method_label, "deny", "none", req_start);
                                tracing::info!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                    alias = %ctx.alias,
                                    user = ctx.user.as_deref().unwrap_or(""),
                                    method = %ctx.method,
                                    verdict = "deny",
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    "unsupported platform version on validated request"
                                );
                                if send_call_exception(
                                    &mut client_write,
                                    &msg,
                                    write_timeout,
                                    &session_cancel,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                        };

                        let val_span = tracing::info_span!(
                            "validate",
                            conn_id,
                            req_id = %req_id
                        );
                        let eval_outcome = tokio::select! {
                            biased;
                            _ = session_cancel.cancelled() => {
                                drop(body);
                                tracing::warn!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                    alias = %ctx.alias,
                                    user = ctx.user.as_deref().unwrap_or(""),
                                    method = %ctx.method,
                                    verdict = "error",
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    "session cancelled during rule evaluation"
                                );
                                break;
                            }
                            res = rules.evaluate(&ctx).instrument(val_span) => res,
                        };
                        match eval_outcome {
                            ValidationOutcome::Reject { rule_id, message } => {
                                // SPEC §4.3 row 1: validator reject keeps client & upstream untouched
                                drop(body);
                                record_req_metrics(
                                    metrics.as_ref(),
                                    &ctx.method,
                                    "deny",
                                    &candidate.addr.to_string(),
                                    req_start,
                                );
                                tracing::info!(
                                    conn_id,
                                    req_id = %req_id,
                                    client_addr = %client_addr,
                                    platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                    upstream = %candidate.addr,
                                    alias = %ctx.alias,
                                    user = ctx.user.as_deref().unwrap_or(""),
                                    method = %ctx.method,
                                    verdict = "deny",
                                    rule_id = %rule_id,
                                    duration_ms = req_start.elapsed().as_millis() as u64,
                                    "request rejected by validator"
                                );
                                if send_call_exception(
                                    &mut client_write,
                                    &message,
                                    write_timeout,
                                    &session_cancel,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                            ValidationOutcome::Allow => {}
                        }

                        // Route Commit Point: commit candidate & ensure upstream connection
                        let need_reconnect = match &upstream {
                            Some(u) => {
                                u.target.addr != candidate.addr
                                    || u.last_used.elapsed() >= storage_idle_timeout
                            }
                            None => true,
                        };
                        if need_reconnect {
                            upstream = None;
                            match connect_upstream(
                                &candidate,
                                connect_timeout,
                                read_timeout,
                                srv.max_header_bytes,
                                &session_cancel,
                            )
                            .await
                            {
                                Ok(u) => upstream = Some(u),
                                Err(msg) => {
                                    // SPEC §4.3 row 6 (a1): upstream_bytes_written == 0 & full body framed -> keep-alive open
                                    drop(body);
                                    let up_s = candidate.addr.to_string();
                                    record_up_err(metrics.as_ref(), &up_s, "connect");
                                    record_req_metrics(metrics.as_ref(), method_label, "error", &up_s, req_start);
                                    tracing::warn!(
                                        conn_id,
                                        req_id = %req_id,
                                        client_addr = %client_addr,
                                        platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                        upstream = %up_s,
                                        alias = %ctx.alias,
                                        user = ctx.user.as_deref().unwrap_or(""),
                                        method = %ctx.method,
                                        verdict = "error",
                                        duration_ms = req_start.elapsed().as_millis() as u64,
                                        error = %msg,
                                        "upstream connect failed"
                                    );
                                    if send_call_exception(
                                        &mut client_write,
                                        &msg,
                                        write_timeout,
                                        &session_cancel,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                            }
                        }

                        selected_target = Some(candidate.clone());
                        let u = upstream.as_mut().expect("upstream connected");

                        let mut upstream_bytes_written: u64 = 0;
                        let send_res = match flush_pending_control_frames(
                            &mut u.writer,
                            &mut pending_control_frames,
                            &mut pending_control_bytes,
                            write_timeout,
                            &session_cancel,
                            &mut upstream_bytes_written,
                        )
                        .await
                        {
                            Ok(()) => {
                                send_framed_body_to_upstream(
                                    &mut u.writer,
                                    &raw_header,
                                    &body,
                                    write_timeout,
                                    &session_cancel,
                                    &mut upstream_bytes_written,
                                )
                                .await
                            }
                            Err(err) => Err(err),
                        };
                        drop(body);

                        if let Err(err) = send_res {
                            let target_addr = u.target.addr;
                            let up_s = target_addr.to_string();
                            record_up_err(metrics.as_ref(), &up_s, "write");
                            record_req_metrics(metrics.as_ref(), method_label, "error", &up_s, req_start);
                            tracing::warn!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                upstream = %up_s,
                                alias = %ctx.alias,
                                user = ctx.user.as_deref().unwrap_or(""),
                                method = %ctx.method,
                                verdict = "error",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                error = %err,
                                "validated upstream body write failed"
                            );
                            upstream = None;
                            let _ = send_call_exception(
                                &mut client_write,
                                &upstream_comm_error_msg(target_addr, &err),
                                write_timeout,
                                &session_cancel,
                            )
                            .await;
                            if upstream_bytes_written == 0 {
                                continue;
                            } else {
                                break;
                            }
                        }
                        u.last_used = Instant::now();

                        let up_s = u.target.addr.to_string();
                        if !relay_upstream_response(
                            u,
                            &mut client_reader,
                            &mut client_write,
                            upstream_read_timeout,
                            write_timeout,
                            half_close_grace,
                            &session_cancel,
                        )
                        .await
                        {
                            record_up_err(metrics.as_ref(), &up_s, "read");
                            record_req_metrics(metrics.as_ref(), method_label, "error", &up_s, req_start);
                            tracing::warn!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                                upstream = %up_s,
                                alias = %ctx.alias,
                                user = ctx.user.as_deref().unwrap_or(""),
                                method = %ctx.method,
                                verdict = "error",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                "validated upstream response relay failed"
                            );
                            break;
                        }
                        record_req_metrics(metrics.as_ref(), method_label, "allow", &up_s, req_start);
                        tracing::info!(
                            conn_id,
                            req_id = %req_id,
                            client_addr = %client_addr,
                            platform_version = ctx.platform_version.as_deref().unwrap_or(""),
                            upstream = %up_s,
                            alias = %ctx.alias,
                            user = ctx.user.as_deref().unwrap_or(""),
                            method = %ctx.method,
                            verdict = "allow",
                            duration_ms = req_start.elapsed().as_millis() as u64,
                            "validated request completed"
                        );
                        continue;
                    }

                    // Non-validated XML (or empty XML) -> streaming pass-through
                    let method_label = method.as_deref().unwrap_or("xml");
                    let stream_alias = preamble_meta.map(|m| m.alias.as_str()).unwrap_or("");
                    let candidate = match dispatcher.resolve(
                        platform_version.as_deref(),
                        selected_target.as_ref(),
                    ) {
                        Ok(t) => t,
                        Err(msg) => {
                            // SPEC §4.3 row 5: reject on non-validated POST closes client
                            record_req_metrics(metrics.as_ref(), method_label, "deny", "none", req_start);
                            tracing::info!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                platform_version = platform_version.as_deref().unwrap_or(""),
                                alias = %stream_alias,
                                method = method_label,
                                verdict = "deny",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                "unsupported platform version on streaming request"
                            );
                            let _ = send_call_exception(
                                &mut client_write,
                                &msg,
                                write_timeout,
                                &session_cancel,
                            )
                            .await;
                            break;
                        }
                    };

                    if !stream_request_and_relay(
                        &candidate,
                        &mut selected_target,
                        &mut upstream,
                        &mut pending_control_frames,
                        &mut pending_control_bytes,
                        &mut client_reader,
                        &mut client_write,
                        &raw_header,
                        &preamble_bytes,
                        framing,
                        srv,
                        connect_timeout,
                        read_timeout,
                        write_timeout,
                        storage_idle_timeout,
                        half_close_grace,
                        &session_cancel,
                        metrics.as_ref(),
                        method_label,
                        req_start,
                        conn_id,
                        &req_id,
                        &client_addr,
                        platform_version.as_deref().unwrap_or(""),
                        stream_alias,
                    )
                    .await
                    {
                        break;
                    }
                } else {
                    // BinaryLength or UnlengthenedOpaque -> versionless streaming pass-through
                    let candidate = match dispatcher.resolve(None, selected_target.as_ref()) {
                        Ok(t) => t,
                        Err(msg) => {
                            record_req_metrics(metrics.as_ref(), "opaque", "deny", "none", req_start);
                            tracing::info!(
                                conn_id,
                                req_id = %req_id,
                                client_addr = %client_addr,
                                method = "opaque",
                                verdict = "deny",
                                duration_ms = req_start.elapsed().as_millis() as u64,
                                "unsupported/missing route on opaque request"
                            );
                            let _ = send_call_exception(
                                &mut client_write,
                                &msg,
                                write_timeout,
                                &session_cancel,
                            )
                            .await;
                            break;
                        }
                    };

                    if !stream_request_and_relay(
                        &candidate,
                        &mut selected_target,
                        &mut upstream,
                        &mut pending_control_frames,
                        &mut pending_control_bytes,
                        &mut client_reader,
                        &mut client_write,
                        &raw_header,
                        &[],
                        framing,
                        srv,
                        connect_timeout,
                        read_timeout,
                        write_timeout,
                        storage_idle_timeout,
                        half_close_grace,
                        &session_cancel,
                        metrics.as_ref(),
                        "opaque",
                        req_start,
                        conn_id,
                        &req_id,
                        &client_addr,
                        "",
                        "",
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }
    }

    // Bounded non-blocking drain (at most 256 KiB) so Windows emits FIN rather than RST over a just-sent response.
    let mut drain = [0u8; 65536];
    for _ in 0..4 {
        match client_write.0.try_read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn wait_next_client_frame(
    client_reader: &mut FrameReader<ClientReadHalf>,
    client_write: &mut ClientWriteHalf,
    upstream: &mut Option<UpstreamConn>,
    idle_timeout: Duration,
    read_timeout: Duration,
    probe_interval: Duration,
    storage_idle_timeout: Duration,
    write_timeout: Duration,
    session_cancel: &CancellationToken,
) -> io::Result<Option<Frame>> {
    let entered_at = Instant::now();
    let idle_deadline = entered_at + idle_timeout;
    let mut next_probe = entered_at + probe_interval;
    let start_read_seq = client_reader.reader_ref().read_seq();
    let read_notify = client_reader.reader_ref().read_notify.clone();

    loop {
        let progressed = client_reader.reader_ref().read_seq() > start_read_seq;
        let header_active = client_reader.has_buffered_bytes() || progressed;
        let header_base = if progressed {
            client_reader.reader_ref().last_read_instant()
        } else {
            entered_at
        };
        let storage_deadline = upstream
            .as_ref()
            .map(|u| u.last_used + storage_idle_timeout)
            .unwrap_or_else(|| entered_at + Duration::from_secs(86400));
        let next_wake = if header_active {
            storage_deadline.min(header_base + read_timeout)
        } else {
            idle_deadline.min(next_probe).min(storage_deadline)
        };

        tokio::select! {
            biased;
            _ = session_cancel.cancelled() => return Ok(None),
            res = client_reader.next_frame() => return res,
            _ = read_notify.notified() => continue,
            _ = tokio::time::sleep_until(next_wake) => {
                let now = Instant::now();
                if header_active && now >= header_base + read_timeout {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "client header read timeout",
                    ));
                }
                if !header_active && now >= idle_deadline {
                    return Ok(None);
                }
                if let Some(ref u) = upstream {
                    if now >= u.last_used + storage_idle_timeout {
                        *upstream = None;
                    }
                }
                if !header_active && now >= next_probe {
                    write_with_timeout(client_write, &PING, write_timeout, session_cancel).await?;
                    next_probe = now + probe_interval;
                }
            }
        }
    }
}

async fn connect_upstream(
    target: &UpstreamTarget,
    connect_timeout: Duration,
    read_timeout: Duration,
    max_header_bytes: usize,
    session_cancel: &CancellationToken,
) -> Result<UpstreamConn, String> {
    let stream = tokio::select! {
        biased;
        _ = session_cancel.cancelled() => return Err("сеанс отменён".to_string()),
        res = tokio::time::timeout(connect_timeout, TcpStream::connect(target.addr)) => {
            match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(upstream_comm_error_msg(target.addr, &e)),
                Err(_) => return Err(upstream_comm_error_msg(target.addr, &io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))),
            }
        }
    };

    let _ = stream.set_nodelay(true);
    let (mut read_half, write_half) = stream.into_split();

    let mut hello_buf = [0u8; 5];
    let hello_res = tokio::select! {
        biased;
        _ = session_cancel.cancelled() => return Err("сеанс отменён".to_string()),
        res = tokio::time::timeout(read_timeout, read_half.read_exact(&mut hello_buf)) => res,
    };

    match hello_res {
        Ok(Ok(_)) if hello_buf == HELLO => {}
        Ok(Ok(_)) => {
            return Err(format!(
                "Ошибка связи с сервером хранилища 1С (upstream '{}'): некорректное приветствие.",
                target.addr
            ));
        }
        Ok(Err(e)) => return Err(upstream_comm_error_msg(target.addr, &e)),
        Err(_) => {
            return Err(upstream_comm_error_msg(
                target.addr,
                &io::Error::new(io::ErrorKind::TimedOut, "greeting timeout"),
            ));
        }
    }

    Ok(UpstreamConn {
        target: target.clone(),
        reader: FrameReader::new(UpstreamReadHalf::new(read_half), max_header_bytes),
        writer: write_half,
        last_used: Instant::now(),
    })
}

const MAX_PENDING_CONTROL_FRAMES: usize = 16;
const MAX_PENDING_CONTROL_BYTES: usize = 16 * 1024;

async fn queue_or_forward_control(
    upstream: &mut Option<UpstreamConn>,
    pending: &mut Vec<bytes::Bytes>,
    pending_bytes: &mut usize,
    payload: bytes::Bytes,
    storage_idle_timeout: Duration,
    write_timeout: Duration,
    session_cancel: &CancellationToken,
) {
    if let Some(ref mut u) = upstream {
        if u.last_used.elapsed() < storage_idle_timeout
            && flush_pending_control_frames(
                &mut u.writer,
                pending,
                pending_bytes,
                write_timeout,
                session_cancel,
                &mut 0u64,
            )
            .await
            .is_ok()
            && write_upstream_with_timeout(&mut u.writer, &payload, write_timeout, session_cancel)
                .await
                .is_ok()
        {
            u.last_used = Instant::now();
            return;
        }
        *upstream = None;
    }

    if payload.len() > MAX_PENDING_CONTROL_BYTES {
        tracing::debug!(
            len = payload.len(),
            "ignored oversized pending control frame"
        );
        return;
    }

    while pending.len() >= MAX_PENDING_CONTROL_FRAMES
        || pending_bytes.saturating_add(payload.len()) > MAX_PENDING_CONTROL_BYTES
    {
        if pending.is_empty() {
            break;
        }
        let dropped = pending.remove(0);
        *pending_bytes = pending_bytes.saturating_sub(dropped.len());
        tracing::debug!(
            dropped_len = dropped.len(),
            "dropped oldest pending control frame due to buffer limit"
        );
    }

    *pending_bytes = pending_bytes.saturating_add(payload.len());
    pending.push(payload);
}

async fn flush_pending_control_frames(
    writer: &mut OwnedWriteHalf,
    pending: &mut Vec<bytes::Bytes>,
    pending_bytes: &mut usize,
    write_timeout: Duration,
    session_cancel: &CancellationToken,
    upstream_bytes_written: &mut u64,
) -> io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    for frame in pending.iter() {
        write_upstream_with_timeout(writer, frame, write_timeout, session_cancel).await?;
        *upstream_bytes_written = upstream_bytes_written.saturating_add(frame.len() as u64);
    }
    pending.clear();
    *pending_bytes = 0;
    Ok(())
}

async fn send_framed_body_to_upstream(
    writer: &mut OwnedWriteHalf,
    raw_header: &[u8],
    body: &Arc<FramedBody>,
    write_timeout: Duration,
    session_cancel: &CancellationToken,
    upstream_bytes_written: &mut u64,
) -> io::Result<()> {
    write_tracked(writer, raw_header, write_timeout, session_cancel, upstream_bytes_written).await?;
    match body.as_ref() {
        FramedBody::InMemory { data, .. } => {
            write_tracked(writer, data, write_timeout, session_cancel, upstream_bytes_written).await?;
        }
        FramedBody::Spilled { len, .. } => {
            let expected_len = *len;
            let body_arc = Arc::clone(body);
            let task_guard = SpoolTaskGuard::enter();
            let std_file = tokio::task::spawn_blocking(move || -> io::Result<std::fs::File> {
                let _task_guard = task_guard;
                let FramedBody::Spilled { guard, .. } = body_arc.as_ref() else {
                    return Err(io::Error::other("unexpected body variant"));
                };
                let mut f = guard.file.as_file().try_clone()?;
                let actual_len = f.metadata()?.len();
                if actual_len != expected_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("spilled spool file size mismatch: expected {expected_len}, got {actual_len}"),
                    ));
                }
                f.seek(SeekFrom::Start(0))?;
                Ok(f)
            })
            .await
            .map_err(|e| io::Error::other(format!("open spool task failed: {e}")))??;
            let mut file = tokio::fs::File::from_std(std_file);
            let mut buf = vec![0u8; 64 * 1024];
            let mut remaining = expected_len;
            while remaining > 0 {
                let max_read = (remaining as usize).min(buf.len());
                let n = file.read(&mut buf[..max_read]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "spilled spool file truncated before recorded length",
                    ));
                }
                write_tracked(
                    writer,
                    &buf[..n],
                    write_timeout,
                    session_cancel,
                    upstream_bytes_written,
                )
                .await?;
                remaining -= n as u64;
            }
        }
    }
    write_tracked(writer, &END_MARKER, write_timeout, session_cancel, upstream_bytes_written).await?;
    Ok(())
}

async fn write_tracked(
    writer: &mut OwnedWriteHalf,
    data: &[u8],
    write_timeout: Duration,
    session_cancel: &CancellationToken,
    upstream_bytes_written: &mut u64,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < data.len() {
        let res = tokio::select! {
            biased;
            _ = session_cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            res = tokio::time::timeout(write_timeout, writer.write(&data[offset..])) => res,
        };
        match res {
            Ok(Ok(0)) => return Err(io::Error::new(io::ErrorKind::WriteZero, "upstream write zero")),
            Ok(Ok(n)) => {
                offset += n;
                *upstream_bytes_written = upstream_bytes_written.saturating_add(n as u64);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream write timeout")),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn stream_request_and_relay(
    candidate: &UpstreamTarget,
    selected_target: &mut Option<UpstreamTarget>,
    upstream: &mut Option<UpstreamConn>,
    pending_control_frames: &mut Vec<bytes::Bytes>,
    pending_control_bytes: &mut usize,
    client_reader: &mut FrameReader<ClientReadHalf>,
    client_write: &mut ClientWriteHalf,
    raw_header: &[u8],
    preamble_bytes: &[u8],
    framing: BodyFraming,
    srv: &ServerConfig,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
    storage_idle_timeout: Duration,
    half_close_grace: Duration,
    session_cancel: &CancellationToken,
    metrics: Option<&Arc<MetricsRegistry>>,
    method_label: &str,
    req_start: Instant,
    conn_id: u64,
    req_id: &str,
    client_addr: &str,
    platform_version: &str,
    alias: &str,
) -> bool {
    let up_s = candidate.addr.to_string();
    let need_reconnect = match upstream {
        Some(u) => u.target.addr != candidate.addr || u.last_used.elapsed() >= storage_idle_timeout,
        None => true,
    };
    if need_reconnect {
        *upstream = None;
        match connect_upstream(
            candidate,
            connect_timeout,
            read_timeout,
            srv.max_header_bytes,
            session_cancel,
        )
        .await
        {
            Ok(u) => *upstream = Some(u),
            Err(msg) => {
                // SPEC §4.3 row 6 (a2): upstream_bytes_written == 0 & streaming -> crs:call_exception + close client
                record_up_err(metrics, &up_s, "connect");
                record_req_metrics(metrics, method_label, "error", &up_s, req_start);
                tracing::warn!(
                    conn_id,
                    req_id = %req_id,
                    client_addr = %client_addr,
                    platform_version = %platform_version,
                    upstream = %up_s,
                    alias = %alias,
                    method = method_label,
                    verdict = "error",
                    duration_ms = req_start.elapsed().as_millis() as u64,
                    error = %msg,
                    "upstream connect failed on streaming request"
                );
                let _ = send_call_exception(client_write, &msg, write_timeout, session_cancel).await;
                return false;
            }
        }
    }

    *selected_target = Some(candidate.clone());
    let u = upstream.as_mut().expect("upstream connected");

    let mut upstream_bytes_written: u64 = 0;
    if let Err(err) = flush_pending_control_frames(
        &mut u.writer,
        pending_control_frames,
        pending_control_bytes,
        write_timeout,
        session_cancel,
        &mut upstream_bytes_written,
    )
    .await
    {
        record_up_err(metrics, &up_s, "write");
        record_req_metrics(metrics, method_label, "error", &up_s, req_start);
        tracing::warn!(
            conn_id,
            req_id = %req_id,
            client_addr = %client_addr,
            platform_version = %platform_version,
            upstream = %up_s,
            alias = %alias,
            method = method_label,
            verdict = "error",
            duration_ms = req_start.elapsed().as_millis() as u64,
            error = %err,
            "upstream control frame flush failed on streaming request"
        );
        let target_addr = u.target.addr;
        *upstream = None;
        let _ = send_call_exception(
            client_write,
            &upstream_comm_error_msg(target_addr, &err),
            write_timeout,
            session_cancel,
        )
        .await;
        return false;
    }

    if let Err(err) = write_tracked(
        &mut u.writer,
        raw_header,
        write_timeout,
        session_cancel,
        &mut upstream_bytes_written,
    )
    .await
    {
        record_up_err(metrics, &up_s, "write");
        record_req_metrics(metrics, method_label, "error", &up_s, req_start);
        tracing::warn!(
            conn_id,
            req_id = %req_id,
            client_addr = %client_addr,
            platform_version = %platform_version,
            upstream = %up_s,
            alias = %alias,
            method = method_label,
            verdict = "error",
            duration_ms = req_start.elapsed().as_millis() as u64,
            error = %err,
            "upstream header write failed on streaming request"
        );
        let _ = send_call_exception(
            client_write,
            &upstream_comm_error_msg(u.target.addr, &err),
            write_timeout,
            session_cancel,
        )
        .await;
        return false;
    }

    let mut tracked = TrackedWriter::new(&mut u.writer);
    let stream_res = tokio::select! {
        biased;
        _ = session_cancel.cancelled() => {
            record_req_metrics(metrics, method_label, "error", &up_s, req_start);
            tracing::warn!(
                conn_id,
                req_id = %req_id,
                client_addr = %client_addr,
                platform_version = %platform_version,
                upstream = %up_s,
                alias = %alias,
                method = method_label,
                verdict = "error",
                duration_ms = req_start.elapsed().as_millis() as u64,
                "session cancelled during streaming request"
            );
            return false;
        }
        res = client_reader.stream_rest_to_with_timeouts(
            preamble_bytes,
            framing,
            srv.max_request_body_bytes,
            &mut tracked,
            read_timeout,
            write_timeout,
        ) => res,
    };

    if let Err(err) = stream_res {
        if let Some(w_err) = tracked.write_error {
            record_up_err(metrics, &up_s, "write");
            tracing::warn!(
                conn_id,
                req_id = %req_id,
                client_addr = %client_addr,
                platform_version = %platform_version,
                upstream = %up_s,
                alias = %alias,
                method = method_label,
                verdict = "error",
                duration_ms = req_start.elapsed().as_millis() as u64,
                error = %w_err,
                "upstream write failed during streaming request"
            );
            let _ = send_call_exception(
                client_write,
                &upstream_comm_error_msg(u.target.addr, &w_err),
                write_timeout,
                session_cancel,
            )
            .await;
        } else if tracked.in_write && err.kind() == io::ErrorKind::TimedOut {
            // write_all_with_timeout cancelled poll_write while TrackedWriter was pending
            record_up_err(metrics, &up_s, "write");
            tracing::warn!(
                conn_id,
                req_id = %req_id,
                client_addr = %client_addr,
                platform_version = %platform_version,
                upstream = %up_s,
                alias = %alias,
                method = method_label,
                verdict = "error",
                duration_ms = req_start.elapsed().as_millis() as u64,
                error = %err,
                "upstream write timeout during streaming request"
            );
            let _ = send_call_exception(
                client_write,
                &upstream_comm_error_msg(u.target.addr, &err),
                write_timeout,
                session_cancel,
            )
            .await;
        } else {
            // Mid-stream max_request_body_bytes overflow or client disconnect -> clean close without crs:call_exception
            tracing::warn!(
                conn_id,
                req_id = %req_id,
                client_addr = %client_addr,
                platform_version = %platform_version,
                upstream = %up_s,
                alias = %alias,
                method = method_label,
                verdict = "error",
                duration_ms = req_start.elapsed().as_millis() as u64,
                error = %err,
                "streaming request aborted without crs:call_exception"
            );
        }
        record_req_metrics(metrics, method_label, "error", &up_s, req_start);
        return false;
    }

    u.last_used = Instant::now();
    let upstream_read_timeout = Duration::from_millis(srv.upstream_read_timeout_ms.max(1));
    let ok = relay_upstream_response(
        u,
        client_reader,
        client_write,
        upstream_read_timeout,
        write_timeout,
        half_close_grace,
        session_cancel,
    )
    .await;
    if ok {
        record_req_metrics(metrics, method_label, "allow", &up_s, req_start);
        tracing::info!(
            conn_id,
            req_id = %req_id,
            client_addr = %client_addr,
            platform_version = %platform_version,
            upstream = %up_s,
            alias = %alias,
            method = method_label,
            verdict = "allow",
            duration_ms = req_start.elapsed().as_millis() as u64,
            "streaming request completed"
        );
    } else {
        record_up_err(metrics, &up_s, "read");
        record_req_metrics(metrics, method_label, "error", &up_s, req_start);
        tracing::warn!(
            conn_id,
            req_id = %req_id,
            client_addr = %client_addr,
            platform_version = %platform_version,
            upstream = %up_s,
            alias = %alias,
            method = method_label,
            verdict = "error",
            duration_ms = req_start.elapsed().as_millis() as u64,
            "upstream response relay failed on streaming request"
        );
    }
    ok
}

#[allow(clippy::too_many_arguments)]
async fn relay_upstream_response(
    u: &mut UpstreamConn,
    client_reader: &mut FrameReader<ClientReadHalf>,
    client_write: &mut ClientWriteHalf,
    upstream_read_timeout: Duration,
    write_timeout: Duration,
    half_close_grace: Duration,
    session_cancel: &CancellationToken,
) -> bool {
    let mut client_response_bytes_sent: u64 = 0;
    let mut client_half_closed = false;
    let mut stop_peek = false;

    loop {
        let up_read_notify = u.reader.reader_ref().read_notify.clone();
        let up_epoch = u.reader.reader_ref().epoch;
        let up_last_read_ms = u.reader.reader_ref().last_read_ms.clone();
        let mut upstream_deadline = Instant::now()
            + if client_response_bytes_sent >= 1 || !client_half_closed {
                upstream_read_timeout
            } else {
                half_close_grace
            };

        let frame = {
            let frame_fut = u.reader.next_frame();
            tokio::pin!(frame_fut);

            loop {
                let frame_res = tokio::select! {
                    biased;
                    _ = session_cancel.cancelled() => return false,
                    _ = tokio::time::sleep_until(upstream_deadline) => {
                        if client_response_bytes_sent == 0 {
                            let _ = send_call_exception(
                                client_write,
                                &upstream_comm_error_msg(
                                    u.target.addr,
                                    &io::Error::new(io::ErrorKind::TimedOut, "upstream read timeout"),
                                ),
                                write_timeout,
                                session_cancel,
                            )
                            .await;
                        }
                        return false;
                    }
                    _ = up_read_notify.notified() => {
                        let base = up_epoch + Duration::from_millis(up_last_read_ms.load(Ordering::Relaxed));
                        upstream_deadline = base + if client_response_bytes_sent >= 1 || !client_half_closed {
                            upstream_read_timeout
                        } else {
                            half_close_grace
                        };
                        continue;
                    }
                    hc = async {
                        let mut peek_buf = [0u8; 1];
                        client_reader.reader_ref().stream().peek(&mut peek_buf).await
                    }, if !stop_peek => {
                        match hc {
                            Ok(0) => {
                                client_half_closed = true;
                                stop_peek = true;
                                if client_response_bytes_sent == 0 {
                                    upstream_deadline = Instant::now() + half_close_grace;
                                }
                                continue;
                            }
                            Ok(_) => {
                                stop_peek = true;
                                continue;
                            }
                            Err(_) => return false,
                        }
                    }
                    res = &mut frame_fut => res,
                };

                match frame_res {
                    Ok(Some(f)) => break f,
                    Ok(None) => {
                        if client_response_bytes_sent == 0 {
                            let _ = send_call_exception(
                                client_write,
                                &upstream_comm_error_msg(
                                    u.target.addr,
                                    &io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed"),
                                ),
                                write_timeout,
                                session_cancel,
                            )
                            .await;
                        }
                        return false;
                    }
                    Err(err) => {
                        if client_response_bytes_sent == 0 {
                            let _ = send_call_exception(
                                client_write,
                                &upstream_comm_error_msg(u.target.addr, &err),
                                write_timeout,
                                session_cancel,
                            )
                            .await;
                        }
                        return false;
                    }
                }
            }
        };

        match frame {
            Frame::Ping => {
                if write_with_timeout(client_write, &PING, write_timeout, session_cancel)
                    .await
                    .is_err()
                {
                    return false;
                }
                client_response_bytes_sent = client_response_bytes_sent.saturating_add(4);
            }
            Frame::EchoProbe(echo) => {
                if write_with_timeout(client_write, &echo, write_timeout, session_cancel)
                    .await
                    .is_err()
                {
                    return false;
                }
                client_response_bytes_sent = client_response_bytes_sent.saturating_add(20);
            }
            Frame::Control(_) => {}
            Frame::MessageHeader {
                raw_header,
                framing,
            } => {
                if write_with_timeout(client_write, &raw_header, write_timeout, session_cancel)
                    .await
                    .is_err()
                {
                    return false;
                }
                client_response_bytes_sent =
                    client_response_bytes_sent.saturating_add(raw_header.len() as u64);

                let mut tracked = TrackedWriter::new(client_write);
                let body_res = tokio::select! {
                    biased;
                    _ = session_cancel.cancelled() => return false,
                    res = u.reader.stream_rest_to_with_timeouts(
                        &[],
                        framing,
                        u64::MAX,
                        &mut tracked,
                        upstream_read_timeout,
                        write_timeout,
                    ) => res,
                };
                client_response_bytes_sent =
                    client_response_bytes_sent.saturating_add(tracked.bytes_written);

                if body_res.is_err() {
                    // client_response_bytes_sent >= 1 already (raw_header was written) -> never inject crs:call_exception
                    let _ = client_response_bytes_sent;
                    return false;
                }

                u.last_used = Instant::now();
                return true;
            }
        }
    }
}

async fn write_with_timeout(
    writer: &mut ClientWriteHalf,
    data: &[u8],
    write_timeout: Duration,
    cancel: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        res = tokio::time::timeout(write_timeout, writer.write_all(data)) => {
            match res {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout")),
            }
        }
    }
}

async fn write_upstream_with_timeout(
    writer: &mut OwnedWriteHalf,
    data: &[u8],
    write_timeout: Duration,
    cancel: &CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        res = tokio::time::timeout(write_timeout, writer.write_all(data)) => {
            match res {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout")),
            }
        }
    }
}

pub fn format_call_exception(message: &str) -> Vec<u8> {
    build_call_exception(message).to_vec()
}

async fn send_call_exception(
    client_write: &mut ClientWriteHalf,
    message: &str,
    write_timeout: Duration,
    cancel: &CancellationToken,
) -> io::Result<()> {
    let packet = build_call_exception(message);
    write_with_timeout(client_write, &packet, write_timeout, cancel).await
}

fn upstream_comm_error_msg(addr: std::net::SocketAddr, err: &io::Error) -> String {
    format!(
        "Ошибка связи с сервером хранилища 1С (upstream '{addr}'): {err}.\n\
         Повторите операцию позже или обратитесь к администратору хранилища."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[tokio::test]
    async fn test_send_framed_body_rejects_spilled_truncation_and_growth() {
        let tmp = tempfile::tempdir_in(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let quotas = ResourceQuotas::new(4096, 65536, Duration::from_millis(100));
        let cancel = CancellationToken::new();

        for (actual_len, expected_len) in [(90u64, 100u64), (110u64, 100u64)] {
            let mut guard = quotas.create_spool(tmp.path(), &cancel).await.unwrap();
            quotas
                .reserve_spool_bytes(&mut guard, actual_len as usize, &cancel)
                .await
                .unwrap();
            guard
                .file
                .as_file_mut()
                .write_all(&vec![b'A'; actual_len as usize])
                .unwrap();
            guard.file.as_file_mut().flush().unwrap();

            let body = Arc::new(FramedBody::Spilled {
                guard,
                len: expected_len,
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
            let client = TcpStream::connect(addr).await.unwrap();
            let _server = accept_task.await.unwrap();
            let (_, mut write_half) = client.into_split();

            let mut written = 0u64;
            let err = send_framed_body_to_upstream(
                &mut write_half,
                b"POST / HTTP/1.1\r\n\r\n",
                &body,
                Duration::from_millis(500),
                &cancel,
                &mut written,
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }
}
