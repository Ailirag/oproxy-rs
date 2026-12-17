use oproxy::config::{AppConfig, RoutingConfig};
use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
use oproxy::proxy::{run_listener, ResourceQuotas, ShutdownTokens};
use oproxy::types::UnknownVersionPolicy;
use oproxy::validators::RuleEngine;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const HELLO: [u8; 5] = [0x53, 0xF5, 0xC6, 0x1A, 0x7B];
const END_MARKER: [u8; 4] = [0x66, 0x53, 0xB2, 0xA6];

static SPOOL_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn make_rule_engine(_rules_toml: &str) -> Arc<RuleEngine> {
    Arc::new(RuleEngine::empty())
}

fn current_handle_count() -> u32 {
    #[cfg(windows)]
    {
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn GetProcessHandleCount(process: isize, handle_count: *mut u32) -> i32;
        }
        let mut count: u32 = 0;
        unsafe {
            if GetProcessHandleCount(GetCurrentProcess(), &mut count) != 0 {
                return count;
            }
        }
        0
    }
    #[cfg(not(windows))]
    {
        std::fs::read_dir("/proc/self/fd")
            .map(|rd| rd.count() as u32)
            .unwrap_or(0)
    }
}

fn current_rss_bytes() -> u64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct ProcessMemoryCounters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn K32GetProcessMemoryInfo(
                process: isize,
                ppsmemcounters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        unsafe {
            let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                return pmc.working_set_size as u64;
            }
        }
        0
    }
    #[cfg(not(windows))]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages.parse::<u64>() {
                    return pages * 4096;
                }
            }
        }
        0
    }
}

fn build_xml_post_exact_body_len(method: &str, total_body_bytes: usize) -> (Vec<u8>, Vec<u8>) {
    let prefix = format!(
        "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <crs:call xmlns:crs=\"http://v8.1c.ru/8.2/crs\" alias=\"repo\" name=\"{method}\" version=\"8.3.22.1\">\
         <crs:auth user=\"test\"/>\
         <crs:params><crs:comment>ONE-1</crs:comment><crs:data>"
    );
    let suffix = "</crs:data></crs:params></crs:call>";
    let overhead = prefix.len() + suffix.len();
    assert!(
        total_body_bytes >= overhead,
        "total_body_bytes ({total_body_bytes}) must be >= XML overhead ({overhead})"
    );
    let data_len = total_body_bytes - overhead;
    let header = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
        total_body_bytes
    )
    .into_bytes();

    let mut body = Vec::with_capacity(total_body_bytes);
    body.extend_from_slice(prefix.as_bytes());
    body.resize(prefix.len() + data_len, b'X');
    body.extend_from_slice(suffix.as_bytes());
    assert_eq!(body.len(), total_body_bytes);
    (header, body)
}

async fn read_until_end_marker(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before END_MARKER",
            ));
        }
        out.extend_from_slice(&tmp[..n]);
        if out.ends_with(&END_MARKER) {
            return Ok(out);
        }
    }
}

async fn read_exact_hello(stream: &mut TcpStream) {
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.expect("read HELLO");
    assert_eq!(buf, HELLO);
}

fn build_http_response(body: &[u8]) -> Vec<u8> {
    let mut pkt = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    pkt.extend_from_slice(body);
    pkt.extend_from_slice(&END_MARKER);
    pkt
}

async fn start_proxy(
    upstream: SocketAddr,
    mutate_cfg: impl FnOnce(&mut AppConfig),
) -> (SocketAddr, ShutdownTokens, tokio::task::JoinHandle<()>) {
    let mut cfg = AppConfig::default();
    cfg.server.listen = "127.0.0.1:0".parse().unwrap();
    cfg.server.temp_dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oproxy-test-default-temp");
    cfg.routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(upstream),
        routes: vec![],
    };
    mutate_cfg(&mut cfg);
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).unwrap());
    let rules = make_rule_engine("[defaults]\n");
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = ShutdownTokens {
        intake_cancel: CancellationToken::new(),
        session_cancel: CancellationToken::new(),
    };
    let sc = ShutdownTokens {
        intake_cancel: shutdown.intake_cancel.clone(),
        session_cancel: shutdown.session_cancel.clone(),
    };
    let handle = tokio::spawn(async move {
        let _ = run_listener(listener, Arc::new(cfg), dispatcher, rules, quotas, sc).await;
    });
    (addr, shutdown, handle)
}

fn count_files_in(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).count())
        .unwrap_or(0)
}

// ============================================================================
// 1. ResourceQuotas Unit Tests (RAM/Spool contention, timeout, cancel, RAII)
// ============================================================================

#[tokio::test]
async fn test_quotas_timeout_and_cancel_and_raii_drop() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let quotas = ResourceQuotas::new(4096, 4096, Duration::from_millis(80));
    let cancel = CancellationToken::new();

    // Exhaust RAM quota
    let mut p1 = quotas.acquire_ram(4096, &cancel).await.unwrap();
    let err = quotas.acquire_ram(1024, &cancel).await.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

    // Dropping p1 releases RAM quota
    drop(p1);
    p1 = quotas.acquire_ram(2048, &cancel).await.unwrap();
    quotas.reserve_ram_bytes(&mut p1, 2048, &cancel).await.unwrap();

    // Exhaust spool quota and test immediate cancellation
    let mut g1 = quotas.create_spool(tmp.path(), &cancel).await.unwrap();
    quotas.reserve_spool_bytes(&mut g1, 4096, &cancel).await.unwrap();
    let spool_path = g1.file.path().to_path_buf();
    assert!(spool_path.exists());

    let cancel2 = CancellationToken::new();
    let cancel2_c = cancel2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        cancel2_c.cancel();
    });
    let start = Instant::now();
    let err2 = quotas.acquire_ram(1024, &cancel2).await.err().unwrap();
    assert_eq!(err2.kind(), std::io::ErrorKind::Interrupted);
    assert!(start.elapsed() < Duration::from_millis(70));

    // Also test pending reserve_spool_bytes cancellation while spool quota is exhausted.
    let mut g2 = quotas.create_spool(tmp.path(), &cancel).await.unwrap();
    let cancel3 = CancellationToken::new();
    let cancel3_c = cancel3.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        cancel3_c.cancel();
    });
    let start_sp = Instant::now();
    let err_sp = quotas
        .reserve_spool_bytes(&mut g2, 1024, &cancel3)
        .await
        .err()
        .unwrap();
    assert_eq!(err_sp.kind(), std::io::ErrorKind::Interrupted);
    assert!(start_sp.elapsed() < Duration::from_millis(70));
    drop(g2);

    // Dropping TempSpoolGuard deletes temp file
    drop(g1);
    assert!(!spool_path.exists());
    drop(p1);
}

// ============================================================================
// 2. 100+ Parallel Clients & max_connections Semaphore Backpressure
// ============================================================================

#[tokio::test]
async fn test_120_parallel_clients_and_max_connections_backpressure() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let active_up = Arc::new(AtomicUsize::new(0));
    let max_active_up = Arc::new(AtomicUsize::new(0));
    let active_c = active_up.clone();
    let max_c = max_active_up.clone();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
            let active_c = active_c.clone();
            let max_c = max_c.clone();
            tokio::spawn(async move {
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                max_c.fetch_max(cur, Ordering::SeqCst);
                s.write_all(&HELLO).await.unwrap();
                let _ = read_until_end_marker(&mut s).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = s.write_all(&build_http_response(b"ok")).await;
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_connections = 16;
    })
    .await;

    let mut tasks = Vec::new();
    for _ in 0..120 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            read_exact_hello(&mut client).await;
            let (hdr, body) = build_xml_post_exact_body_len("DevDepot_getObjects", 512);
            client.write_all(&hdr).await.unwrap();
            client.write_all(&body).await.unwrap();
            client.write_all(&END_MARKER).await.unwrap();
            let resp = read_until_end_marker(&mut client).await.unwrap();
            assert!(resp.windows(2).any(|w| w == b"ok"));
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }
    assert!(
        max_active_up.load(Ordering::SeqCst) <= 16,
        "Semaphore must cap concurrent connections at max_connections=16"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

// ============================================================================
// 3. All 6 max_request_body_bytes Boundary Cases (limit-1, limit, limit+1)
// ============================================================================

#[tokio::test]
async fn test_max_request_body_bytes_6_boundary_cases() {
    let limit: usize = 4096;

    for method in ["DevDepot_commitObjects", "DevDepot_getObjects"] {
        let is_validated = method == "DevDepot_commitObjects";
        for delta in [-1isize, 0, 1] {
            let body_len = (limit as isize + delta) as usize;
            let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_addr = up.local_addr().unwrap();
            let up_conns = Arc::new(AtomicUsize::new(0));
            let up_conns_c = up_conns.clone();

            tokio::spawn(async move {
                while let Ok((mut s, _)) = up.accept().await {
                    up_conns_c.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(&HELLO).await;
                    if read_until_end_marker(&mut s).await.is_ok() {
                        let _ = s.write_all(&build_http_response(b"ok")).await;
                    }
                }
            });

            let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
                cfg.server.max_request_body_bytes = limit as u64;
            })
            .await;

            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            read_exact_hello(&mut client).await;
            let (hdr, body) = build_xml_post_exact_body_len(method, body_len);
            client.write_all(&hdr).await.unwrap();
            client.write_all(&body).await.unwrap();
            client.write_all(&END_MARKER).await.unwrap();

            if delta <= 0 {
                let resp = read_until_end_marker(&mut client).await.unwrap();
                assert!(resp.windows(2).any(|w| w == b"ok"), "{method} delta={delta} must succeed");
                assert_eq!(up_conns.load(Ordering::SeqCst), 1);
            } else if is_validated {
                // Buffered validated overflow -> crs:call_exception, 0 upstream bytes, close client
                let resp = read_until_end_marker(&mut client).await.unwrap();
                assert!(resp.windows(14).any(|w| w == b"call_exception"));
                assert_eq!(up_conns.load(Ordering::SeqCst), 0);
                let mut eof = [0u8; 8];
                assert_eq!(client.read(&mut eof).await.unwrap(), 0);
            } else {
                // Streaming non-validated mid-stream overflow -> clean close WITHOUT crs:call_exception
                let mut received = Vec::new();
                client.read_to_end(&mut received).await.unwrap();
                assert!(
                    !received.windows(14).any(|w| w == b"call_exception"),
                    "mid-stream overflow must NOT emit crs:call_exception"
                );
                assert_eq!(up_conns.load(Ordering::SeqCst), 1, "no auto-replay");
            }

            shutdown.intake_cancel.cancel();
            shutdown.session_cancel.cancel();
        }
    }
}

// ============================================================================
// 4. Spool Quota Exhaustion -> crs:call_exception (0 upstream bytes)
// ============================================================================

#[tokio::test]
async fn test_spool_quota_exhaustion_returns_call_exception_zero_upstream() {
    let _spool_lock = SPOOL_TEST_MUTEX.lock().await;
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let temp_dir = tmp.path().to_path_buf();
    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 2048;
        cfg.server.max_total_body_memory_bytes = 2048;
        cfg.server.max_total_spool_bytes = 4096;
        cfg.server.quota_wait_timeout_ms = 50;
        cfg.server.temp_dir = temp_dir.clone();
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let (hdr, body) = build_xml_post_exact_body_len("DevDepot_commitObjects", 16384);
    client.write_all(&hdr).await.unwrap();
    let _ = client.write_all(&body).await;
    let _ = client.write_all(&END_MARKER).await;

    let resp = read_until_end_marker(&mut client).await.unwrap();
    assert!(resp.windows(14).any(|w| w == b"call_exception"));
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);
    assert_eq!(count_files_in(&temp_dir), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[test]
fn test_cleanup_orphaned_spool_files_respects_ownership() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let dir = tmp.path();

    let unrelated = dir.join("unrelated.tmp");
    let live = dir.join(format!("oproxy-spool-{}-active.tmp", std::process::id()));
    let live_pid = if cfg!(windows) { 4 } else { 1 };
    let system_live = dir.join(format!("oproxy-spool-{live_pid}-inaccessible.tmp"));
    let dead = dir.join("oproxy-spool-999999-orphaned.tmp");
    let dead_creating = dir.join(".oproxy-creating-999999-orphaned.tmp");
    let live_creating = dir.join(format!(".oproxy-creating-{}-active.tmp", std::process::id()));

    std::fs::write(&unrelated, b"keep").unwrap();
    std::fs::write(&live, b"keep").unwrap();
    std::fs::write(&system_live, b"keep").unwrap();
    std::fs::write(&dead, b"remove").unwrap();
    std::fs::write(&dead_creating, b"remove").unwrap();
    std::fs::write(&live_creating, b"keep").unwrap();

    oproxy::proxy::cleanup_orphaned_spool_files(dir);

    assert!(unrelated.exists(), "unrelated file must NOT be deleted");
    assert!(live.exists(), "live PID spool file must NOT be deleted");
    assert!(
        live_creating.exists(),
        "live PID creating spool file must NOT be deleted"
    );
    assert!(
        system_live.exists(),
        "inaccessible/system PID spool file must NOT be deleted"
    );
    assert!(!dead.exists(), "dead PID spool file must be removed");
    assert!(
        !dead_creating.exists(),
        "dead PID creating spool file must be removed"
    );

    // Also verify a locked spool file with a different/dead PID is preserved because try_lock() fails.
    let foreign_locked = dir.join("oproxy-spool-999998-locked.tmp");
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&foreign_locked)
        .unwrap();
    lock_file.try_lock().unwrap();
    oproxy::proxy::cleanup_orphaned_spool_files(dir);
    assert!(
        foreign_locked.exists(),
        "locked foreign-PID spool file must NOT be removed"
    );
    drop(lock_file);
    let _ = std::fs::remove_file(&foreign_locked);

    // Also verify a locked spool file created by ResourceQuotas::create_spool is preserved.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let quotas = ResourceQuotas::new(4096, 4096, Duration::from_millis(50));
        let cancel = CancellationToken::new();
        let guard = quotas.create_spool(dir, &cancel).await.unwrap();
        let spool_path = guard.file.path().to_path_buf();
        oproxy::proxy::cleanup_orphaned_spool_files(dir);
        assert!(spool_path.exists(), "locked active spool file must NOT be removed");
        drop(guard);
    });
}

#[tokio::test]
async fn test_pending_spool_disconnect_above_64kib_releases_immediately() {
    let _spool_lock = SPOOL_TEST_MUTEX.lock().await;
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let temp_dir = tmp.path().to_path_buf();

    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 2048;
        cfg.server.max_total_body_memory_bytes = 2048;
        cfg.server.max_total_spool_bytes = 128 * 1024;
        cfg.server.quota_wait_timeout_ms = 3000;
        cfg.server.temp_dir = temp_dir.clone();
    })
    .await;

    // Client 1 stalls mid-body while holding spool quota (~96 KiB out of 128 KiB)
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut c1).await;
    let (hdr1, body1) = build_xml_post_exact_body_len("DevDepot_commitObjects", 96 * 1024);
    c1.write_all(&hdr1).await.unwrap();
    c1.write_all(&body1[..90 * 1024]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Client 2 sends >64 KiB incomplete body, creating its spool and blocking on spool quota wait
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut c2).await;
    let (hdr2, body2) = build_xml_post_exact_body_len("DevDepot_commitObjects", 96 * 1024);
    c2.write_all(&hdr2).await.unwrap();
    c2.write_all(&body2[..80 * 1024]).await.unwrap();

    // Wait until c2's spool file is on disk AND c2 is actively pending in reserve_spool_bytes
    let deadline = Instant::now() + Duration::from_millis(500);
    while (count_files_in(&temp_dir) < 2 || oproxy::proxy::pending_spool_reserve_count() == 0)
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        count_files_in(&temp_dir),
        2,
        "c1 and pending c2 must both have spool files before c2 disconnects"
    );
    assert!(
        oproxy::proxy::pending_spool_reserve_count() >= 1,
        "c2 must actually be pending in reserve_spool_bytes before disconnect"
    );
    drop(c2);

    // Keep c1 (quota holder) alive and verify c2's spool/session disappeared well before 3000ms quota_wait_timeout_ms
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        count_files_in(&temp_dir),
        1,
        "only c1's spool file should remain while c1 still holds the quota"
    );

    drop(c1);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(count_files_in(&temp_dir), 0, "0 leftover temp files after c1 disconnect");

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_50_spooled_aborted_uploads_above_memory_threshold() {
    let _spool_lock = SPOOL_TEST_MUTEX.lock().await;
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let temp_dir = tmp.path().to_path_buf();
    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 128 * 1024;
        cfg.server.max_total_body_memory_bytes = 2 * 1024 * 1024;
        cfg.server.max_total_spool_bytes = 64 * 1024 * 1024;
        cfg.server.temp_dir = temp_dir.clone();
    })
    .await;

    for _ in 0..50 {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        read_exact_hello(&mut client).await;
        // 512 KiB > 128 KiB max_memory_body_bytes -> every upload spills to disk before abort
        let (hdr, body) = build_xml_post_exact_body_len("DevDepot_commitObjects", 512 * 1024);
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body[..300 * 1024]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        drop(client);
    }

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count_files_in(&temp_dir), 0, "0 leftover spooled temp files");
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}
// ============================================================================

#[tokio::test]
async fn test_large_70mib_commit_and_50_aborted_uploads_no_leaks() {
    let _spool_lock = SPOOL_TEST_MUTEX.lock().await;
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(&HELLO).await;
                let mut tmp = [0u8; 65536];
                let mut tail = Vec::new();
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    tail.extend_from_slice(&tmp[..n]);
                    if tail.len() > 8 {
                        let start = tail.len() - 8;
                        tail.drain(..start);
                    }
                    if tail.ends_with(&END_MARKER) {
                        let _ = s.write_all(&build_http_response(b"big-ok")).await;
                        break;
                    }
                }
            });
        }
    });

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let temp_dir = tmp.path().to_path_buf();
    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 8 * 1024 * 1024;
        cfg.server.max_total_body_memory_bytes = 32 * 1024 * 1024;
        cfg.server.max_total_spool_bytes = 512 * 1024 * 1024;
        cfg.server.temp_dir = temp_dir.clone();
    })
    .await;

    let rss_before = current_rss_bytes();
    let handles_before = current_handle_count();

    // 1. >70 MiB <crs:data> commit
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        read_exact_hello(&mut client).await;
        let prefix = "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <crs:call xmlns:crs=\"http://v8.1c.ru/8.2/crs\" alias=\"repo\" name=\"DevDepot_commitObjects\" version=\"8.3.22.1\">\
             <crs:auth user=\"test\"/>\
             <crs:params><crs:comment>ONE-70</crs:comment><crs:data>";
        let suffix = "</crs:data></crs:params></crs:call>";
        let data_len = 72 * 1024 * 1024usize;
        let total_len = prefix.len() + data_len + suffix.len();
        let hdr = format!(
            "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {total_len}\r\n\r\n"
        );
        client.write_all(hdr.as_bytes()).await.unwrap();
        client.write_all(prefix.as_bytes()).await.unwrap();
        let chunk = vec![b'D'; 256 * 1024];
        let mut rem = data_len;
        while rem > 0 {
            let to_send = rem.min(chunk.len());
            client.write_all(&chunk[..to_send]).await.unwrap();
            rem -= to_send;
        }
        client.write_all(suffix.as_bytes()).await.unwrap();
        client.write_all(&END_MARKER).await.unwrap();
        let resp = read_until_end_marker(&mut client).await.unwrap();
        assert!(resp.windows(6).any(|w| w == b"big-ok"));
    }

    // 2. 50 aborted uploads
    for _ in 0..50 {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        read_exact_hello(&mut client).await;
        let (hdr, body) = build_xml_post_exact_body_len("DevDepot_commitObjects", 512 * 1024);
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body[..256 * 1024]).await.unwrap();
        drop(client); // abrupt abort mid-upload
    }

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count_files_in(&temp_dir), 0, "0 leftover temp files");

    let handles_after = current_handle_count();
    if handles_before > 0 && handles_after > handles_before {
        let handle_growth = handles_after - handles_before;
        assert!(
            handle_growth <= 16,
            "handle leak detected: before={handles_before}, after={handles_after}"
        );
    }

    let rss_after = current_rss_bytes();
    if rss_before > 0 && rss_after > rss_before {
        let growth = rss_after - rss_before;
        assert!(
            growth < 32 * 1024 * 1024,
            "RSS growth {growth} bytes exceeded 32 MiB"
        );
    }

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_spooled_aborted_uploads_above_memory_threshold_zero_leftovers() {
    let _spool_lock = SPOOL_TEST_MUTEX.lock().await;
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let temp_dir = tmp.path().to_path_buf();
    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 256 * 1024;
        cfg.server.max_total_body_memory_bytes = 2 * 1024 * 1024;
        cfg.server.max_total_spool_bytes = 64 * 1024 * 1024;
        cfg.server.temp_dir = temp_dir.clone();
    })
    .await;

    for _ in 0..10 {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        read_exact_hello(&mut client).await;
        // 1 MiB > 256 KiB max_memory_body_bytes -> forces spill to disk before abort
        let (hdr, body) = build_xml_post_exact_body_len("DevDepot_commitObjects", 1024 * 1024);
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body[..600 * 1024]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(client);
    }

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(count_files_in(&temp_dir), 0, "0 leftover spooled temp files");
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_unwritable_temp_dir_enospc_simulation_returns_call_exception() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let blocker_file = tmp.path().join("not-a-dir");
    std::fs::write(&blocker_file, b"file").unwrap();

    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 1024;
        cfg.server.max_total_body_memory_bytes = 1024;
        cfg.server.temp_dir = blocker_file.clone();
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let (hdr, body) = build_xml_post_exact_body_len("DevDepot_commitObjects", 8192);
    client.write_all(&hdr).await.unwrap();
    let _ = client.write_all(&body).await;
    let _ = client.write_all(&END_MARKER).await;

    let resp = read_until_end_marker(&mut client).await.unwrap();
    assert!(resp.windows(14).any(|w| w == b"call_exception"));
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_real_spool_write_enospc_returns_call_exception() {
    let _spool_lock = SPOOL_TEST_MUTEX.lock().await;
    struct EnospcGuard;
    impl Drop for EnospcGuard {
        fn drop(&mut self) {
            oproxy::protocol::set_test_spool_write_enospc(false);
        }
    }

    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let temp_dir = tmp.path().to_path_buf();
    let (proxy_addr, shutdown, _h) = start_proxy(up_addr, |cfg| {
        cfg.server.max_memory_body_bytes = 1024;
        cfg.server.max_total_body_memory_bytes = 1024;
        cfg.server.max_total_spool_bytes = 1024 * 1024;
        cfg.server.temp_dir = temp_dir.clone();
    })
    .await;

    let _guard = EnospcGuard;
    oproxy::protocol::set_test_spool_write_enospc(true);

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let (hdr, body) = build_xml_post_exact_body_len("DevDepot_commitObjects", 8192);
    client.write_all(&hdr).await.unwrap();
    let _ = client.write_all(&body).await;
    let _ = client.write_all(&END_MARKER).await;

    let resp = read_until_end_marker(&mut client).await.unwrap();
    assert!(resp.windows(14).any(|w| w == b"call_exception"));
    assert!(
        oproxy::protocol::test_spool_write_enospc_hit(),
        "ENOSPC injection hook must actually fire"
    );
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(count_files_in(&temp_dir), 0, "0 leftover temp files after ENOSPC");

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}
