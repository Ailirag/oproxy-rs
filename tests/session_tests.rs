use oproxy::config::{AppConfig, RouteConfig, RoutingConfig, RulesConfig, ValidatorsConfig};
use oproxy::dispatcher::{ConfigRouteDispatcher, RouteDispatcher};
use oproxy::proxy::{run_listener, ResourceQuotas, ShutdownTokens};
use oproxy::types::{MatchType, PlatformVersion, UnknownVersionPolicy, UpstreamTarget};
use oproxy::validators::RuleEngine;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const HELLO: [u8; 5] = [0x53, 0xF5, 0xC6, 0x1A, 0x7B];
const END_MARKER: [u8; 4] = [0x66, 0x53, 0xB2, 0xA6];
const PING: [u8; 4] = [0x21, 0x47, 0x54, 0xB3];

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid test SocketAddr")
}

fn make_rule_engine(rules_toml: &str) -> Arc<RuleEngine> {
    let (rules_cfg, _) = RulesConfig::from_toml_str(
        rules_toml,
        std::path::Path::new("."),
        std::path::Path::new("rules.toml"),
    )
    .expect("valid test rules.toml");
    Arc::new(
        RuleEngine::from_rules_config(&rules_cfg, &ValidatorsConfig::default())
            .expect("valid RuleEngine"),
    )
}

fn build_xml_post(method: &str, version: Option<&str>, alias: &str, comment: &str, data_len: usize) -> Vec<u8> {
    let ver_attr = version
        .map(|v| format!(" version=\"{v}\""))
        .unwrap_or_default();
    let data = "A".repeat(data_len);
    let xml = format!(
        "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <crs:call xmlns:crs=\"http://v8.1c.ru/8.2/crs\" alias=\"{alias}\" name=\"{method}\"{ver_attr}>\
         <crs:auth user=\"test\"/>\
         <crs:params><crs:comment>{comment}</crs:comment><crs:data>{data}</crs:data></crs:params>\
         </crs:call>"
    );
    let mut pkt = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
        xml.len()
    )
    .into_bytes();
    pkt.extend_from_slice(xml.as_bytes());
    pkt.extend_from_slice(&END_MARKER);
    pkt
}

fn build_octet_post(payload: &[u8]) -> Vec<u8> {
    let mut pkt = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    pkt.extend_from_slice(payload);
    pkt.extend_from_slice(&END_MARKER);
    pkt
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

async fn read_until_end_marker(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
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

async fn start_test_proxy(
    routing: RoutingConfig,
    rules: Arc<RuleEngine>,
    mutate_cfg: impl FnOnce(&mut AppConfig),
) -> (SocketAddr, ShutdownTokens, tokio::task::JoinHandle<()>) {
    let mut cfg = AppConfig::default();
    cfg.server.listen = addr("127.0.0.1:0");
    cfg.routing = routing;
    mutate_cfg(&mut cfg);
    let dispatcher: Arc<dyn RouteDispatcher> =
        Arc::new(ConfigRouteDispatcher::from_config(&cfg.routing).expect("valid routing"));
    let quotas = Arc::new(ResourceQuotas::new(
        cfg.server.max_total_body_memory_bytes,
        cfg.server.max_total_spool_bytes,
        Duration::from_millis(cfg.server.quota_wait_timeout_ms),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let listen_addr = listener.local_addr().expect("local_addr");
    let shutdown = ShutdownTokens {
        intake_cancel: CancellationToken::new(),
        session_cancel: CancellationToken::new(),
    };
    let shutdown_clone = ShutdownTokens {
        intake_cancel: shutdown.intake_cancel.clone(),
        session_cancel: shutdown.session_cancel.clone(),
    };
    let handle = tokio::spawn(async move {
        let _ = run_listener(listener, Arc::new(cfg), dispatcher, rules, quotas, shutdown_clone).await;
    });
    (listen_addr, shutdown, handle)
}

// ============================================================================
// 1. PlatformVersion & ConfigRouteDispatcher unit tests (SPEC §4.1, §4.2, §9.2)
// ============================================================================

#[test]
fn test_platform_version_parsing_and_padding() {
    assert_eq!("8".parse::<PlatformVersion>().unwrap(), PlatformVersion(8, 0, 0, 0));
    assert_eq!("8.3".parse::<PlatformVersion>().unwrap(), PlatformVersion(8, 3, 0, 0));
    assert_eq!("8.3.22".parse::<PlatformVersion>().unwrap(), PlatformVersion(8, 3, 22, 0));
    assert_eq!(
        "8.3.22.2143".parse::<PlatformVersion>().unwrap(),
        PlatformVersion(8, 3, 22, 2143)
    );

    assert!("".parse::<PlatformVersion>().is_err());
    assert!("8.3.22.1.2".parse::<PlatformVersion>().is_err());
    assert!("8..22".parse::<PlatformVersion>().is_err());
    assert!("8.3.22a".parse::<PlatformVersion>().is_err());
    assert!("8.3.+22".parse::<PlatformVersion>().is_err());
    assert!("8.3.4294967296.1".parse::<PlatformVersion>().is_err());
}

#[test]
fn test_dispatcher_exact_segment_prefix_tilde_range_priority() {
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(addr("127.0.0.1:9000")),
        routes: vec![
            RouteConfig {
                name: "range-8.3.22".into(),
                match_type: MatchType::Range,
                pattern: "~8.3.22".into(),
                upstream: addr("127.0.0.1:9001"),
            },
            RouteConfig {
                name: "prefix-short".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.*".into(),
                upstream: addr("127.0.0.1:9002"),
            },
            RouteConfig {
                name: "prefix-8.3.2".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.2.*".into(),
                upstream: addr("127.0.0.1:9003"),
            },
            RouteConfig {
                name: "prefix-8.3.22".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.22.".into(),
                upstream: addr("127.0.0.1:9004"),
            },
            RouteConfig {
                name: "exact-8.3.22.2143".into(),
                match_type: MatchType::Exact,
                pattern: "8.3.22.2143".into(),
                upstream: addr("127.0.0.1:9005"),
            },
        ],
    };
    let disp = ConfigRouteDispatcher::from_config(&routing).unwrap();

    // Exact beats prefix and range
    assert_eq!(
        disp.resolve(Some("8.3.22.2143"), None).unwrap().addr,
        addr("127.0.0.1:9005")
    );
    // Longest prefix beats shorter prefix and range
    assert_eq!(
        disp.resolve(Some("8.3.22.1000"), None).unwrap().addr,
        addr("127.0.0.1:9004")
    );
    // Segment-aware: 8.3.2.* matches 8.3.2.5, NOT 8.3.22.x or 8.3.20.x
    assert_eq!(
        disp.resolve(Some("8.3.2.5"), None).unwrap().addr,
        addr("127.0.0.1:9003")
    );
    assert_eq!(
        disp.resolve(Some("8.3.20.1"), None).unwrap().addr,
        addr("127.0.0.1:9002")
    );
    // Invalid version skips prefix/range and goes to fallback
    assert_eq!(
        disp.resolve(Some("8.3.2.invalid"), None).unwrap().addr,
        addr("127.0.0.1:9000")
    );
}

#[test]
fn test_dispatcher_tilde_semantics_and_reject_policy() {
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Reject,
        fallback_upstream: None,
        routes: vec![
            RouteConfig {
                name: "tilde-3".into(),
                match_type: MatchType::Range,
                pattern: "~8.3.22".into(),
                upstream: addr("127.0.0.1:9011"),
            },
            RouteConfig {
                name: "tilde-4".into(),
                match_type: MatchType::Range,
                pattern: "~8.3.24.100".into(),
                upstream: addr("127.0.0.1:9012"),
            },
            RouteConfig {
                name: "range-combo".into(),
                match_type: MatchType::Range,
                pattern: ">=8.3.26, <8.3.28".into(),
                upstream: addr("127.0.0.1:9013"),
            },
        ],
    };
    let disp = ConfigRouteDispatcher::from_config(&routing).unwrap();

    assert_eq!(disp.resolve(Some("8.3.22.0"), None).unwrap().addr, addr("127.0.0.1:9011"));
    assert_eq!(disp.resolve(Some("8.3.22.9999"), None).unwrap().addr, addr("127.0.0.1:9011"));
    assert!(disp.resolve(Some("8.3.23.0"), None).is_err());

    assert!(disp.resolve(Some("8.3.24.99"), None).is_err());
    assert_eq!(disp.resolve(Some("8.3.24.100"), None).unwrap().addr, addr("127.0.0.1:9012"));
    assert_eq!(disp.resolve(Some("8.3.24.500"), None).unwrap().addr, addr("127.0.0.1:9012"));
    assert!(disp.resolve(Some("8.3.25.0"), None).is_err());

    assert_eq!(disp.resolve(Some("8.3.26"), None).unwrap().addr, addr("127.0.0.1:9013"));
    assert!(disp.resolve(Some("8.3.28.0"), None).is_err());

    // Versionless reuses current target if set, otherwise rejects
    let cur = UpstreamTarget {
        name: "tilde-3".into(),
        addr: addr("127.0.0.1:9011"),
    };
    assert_eq!(disp.resolve(None, Some(&cur)).unwrap().addr, addr("127.0.0.1:9011"));
    assert!(disp.resolve(None, None).is_err());
}

// ============================================================================
// 2. TCP Session & Routing Lifecycle Tests (SPEC §9.2)
// ============================================================================

#[tokio::test]
async fn test_keep_alive_upstream_switching_and_versionless_after_idle() {
    let up_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_a_addr = up_a.local_addr().unwrap();
    let up_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_b_addr = up_b.local_addr().unwrap();
    let fallback_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = fallback_up.local_addr().unwrap();
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = fallback_hits.clone();

    tokio::spawn(async move {
        while let Ok((_s, _)) = fallback_up.accept().await {
            fb_hits.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Upstream A: handles 1st request (8.3.22), then later reconnect after idle for versionless
    tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = up_a.accept().await.unwrap();
            s.write_all(&HELLO).await.unwrap();
            let _req = read_until_end_marker(&mut s).await.unwrap();
            s.write_all(&build_http_response(b"from-a")).await.unwrap();
        }
    });

    // Upstream B: handles 8.3.25
    tokio::spawn(async move {
        let (mut s, _) = up_b.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _req = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&build_http_response(b"from-b")).await.unwrap();
    });

    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(fallback_addr),
        routes: vec![
            RouteConfig {
                name: "A".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.22.*".into(),
                upstream: up_a_addr,
            },
            RouteConfig {
                name: "B".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.25.*".into(),
                upstream: up_b_addr,
            },
        ],
    };

    let rules = make_rule_engine("[defaults]\n");
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.storage_idle_timeout_ms = 120;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    // 1. Send 8.3.22 -> A
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    let r1 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r1.windows(6).any(|w| w == b"from-a"));

    // 2. Wait > storage_idle_timeout_ms (120ms), then send versionless -> must reconnect to A!
    tokio::time::sleep(Duration::from_millis(220)).await;
    client.write_all(&build_octet_post(b"opaque")).await.unwrap();
    let r2 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r2.windows(6).any(|w| w == b"from-a"));

    // 3. Switch to 8.3.25 -> B
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.25.1"), "repo", "", 0))
        .await
        .unwrap();
    let r3 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r3.windows(6).any(|w| w == b"from-b"));

    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_allow_a_reject_b_then_versionless() {
    let up_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_a_addr = up_a.local_addr().unwrap();
    let up_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_b_addr = up_b.local_addr().unwrap();
    let fb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb.local_addr().unwrap();

    let b_hits = Arc::new(AtomicUsize::new(0));
    let fb_hits = Arc::new(AtomicUsize::new(0));
    let b_hits_c = b_hits.clone();
    let fb_hits_c = fb_hits.clone();

    tokio::spawn(async move {
        while let Ok((_s, _)) = up_b.accept().await {
            b_hits_c.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::spawn(async move {
        while let Ok((_s, _)) = fb.accept().await {
            fb_hits_c.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::spawn(async move {
        let (mut s, _) = up_a.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        // 1st request: Allow(A)
        let _r1 = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&build_http_response(b"ok-a1")).await.unwrap();
        // 2nd request on same socket: versionless -> must still go to A!
        let _r2 = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&build_http_response(b"ok-a2")).await.unwrap();
    });

    let rules_toml = r#"
[defaults]
fail_mode = "fail_closed"

[[rules]]
id = "need-prefix"
enabled = true
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
aliases = ["*"]
pattern = "^ONE-[0-9]+"
error_message = "Bad comment"
"#;
    let rules = make_rule_engine(rules_toml);
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(fb_addr),
        routes: vec![
            RouteConfig {
                name: "A".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.22.*".into(),
                upstream: up_a_addr,
            },
            RouteConfig {
                name: "B".into(),
                match_type: MatchType::Prefix,
                pattern: "8.3.25.*".into(),
                upstream: up_b_addr,
            },
        ],
    };

    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    // 1. Allow(A)
    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-1", 10))
        .await
        .unwrap();
    let r1 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r1.windows(5).any(|w| w == b"ok-a1"));

    // 2. Reject(B)
    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.25.1"), "repo", "BAD", 10))
        .await
        .unwrap();
    let r2 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r2.windows(14).any(|w| w == b"call_exception"));

    // 3. Versionless -> must go to A, not B or fallback!
    client.write_all(&build_octet_post(b"after-reject")).await.unwrap();
    let r3 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r3.windows(5).any(|w| w == b"ok-a2"));

    assert_eq!(b_hits.load(Ordering::SeqCst), 0);
    assert_eq!(fb_hits.load(Ordering::SeqCst), 0);
    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_denial_and_retry() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();

    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        up_conns_c.fetch_add(1, Ordering::SeqCst);
        s.write_all(&HELLO).await.unwrap();
        let _req = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&build_http_response(b"allowed-ok")).await.unwrap();
    });

    let rules_toml = r#"
[[rules]]
id = "need-prefix"
enabled = true
type = "comment_regex"
methods = ["DevDepot_commitObjects"]
aliases = ["*"]
pattern = "^ONE-[0-9]+"
error_message = "Denied"
"#;
    let rules = make_rule_engine(rules_toml);
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    // Initial PING is absorbed locally (0 upstream connections)
    client.write_all(&PING).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    // Denied 2 MiB commit -> crs:call_exception, still 0 upstream connections
    client
        .write_all(&build_xml_post(
            "DevDepot_commitObjects",
            Some("8.3.22.1"),
            "repo",
            "BAD",
            2 * 1024 * 1024,
        ))
        .await
        .unwrap();
    let r1 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r1.windows(14).any(|w| w == b"call_exception"));
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    // Retry with valid comment on same connection -> connects upstream and succeeds
    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-42", 16))
        .await
        .unwrap();
    let r2 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r2.windows(10).any(|w| w == b"allowed-ok"));
    assert_eq!(up_conns.load(Ordering::SeqCst), 1);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_idle_storage_connection_is_replaced() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();

    tokio::spawn(async move {
        // First connection: responds, then expects EOF when proxy closes idle upstream
        let (mut s1, _) = up.accept().await.unwrap();
        up_conns_c.fetch_add(1, Ordering::SeqCst);
        s1.write_all(&HELLO).await.unwrap();
        let _r1 = read_until_end_marker(&mut s1).await.unwrap();
        s1.write_all(&build_http_response(b"first")).await.unwrap();
        let mut buf = [0u8; 16];
        let n = s1.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "first upstream must be closed after idle timeout");

        // Second connection
        let (mut s2, _) = up.accept().await.unwrap();
        up_conns_c.fetch_add(1, Ordering::SeqCst);
        s2.write_all(&HELLO).await.unwrap();
        let _r2 = read_until_end_marker(&mut s2).await.unwrap();
        s2.write_all(&build_http_response(b"second")).await.unwrap();
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.storage_idle_timeout_ms = 120;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    let r1 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r1.windows(5).any(|w| w == b"first"));

    tokio::time::sleep(Duration::from_millis(220)).await;

    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    let r2 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r2.windows(6).any(|w| w == b"second"));
    assert_eq!(up_conns.load(Ordering::SeqCst), 2);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_half_close_can_still_receive_slow_response() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        s.write_all(&build_http_response(b"slow-ok")).await.unwrap();
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.half_close_grace_ms = 2000;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    client.shutdown().await.unwrap(); // half-close write side

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(7).any(|w| w == b"slow-ok"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

// ============================================================================
// 3. Upstream Failure-Transition Matrix (SPEC §9.2 a1, a2, b, c, d)
// ============================================================================

#[tokio::test]
async fn test_upstream_failure_a1_full_body_framed_keeps_client_open() {
    // Upstream closes before HELLO -> upstream_bytes_written == 0 on validated full-body request
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();

    tokio::spawn(async move {
        // 1st attempt: close immediately without HELLO
        let (s1, _) = up.accept().await.unwrap();
        drop(s1);
        // 2nd attempt on same client keep-alive: succeed!
        let (mut s2, _) = up.accept().await.unwrap();
        s2.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s2).await.unwrap();
        s2.write_all(&build_http_response(b"recovered")).await.unwrap();
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-1", 10))
        .await
        .unwrap();
    let r1 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r1.windows(14).any(|w| w == b"call_exception"));

    // Client connection is still open!
    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-1", 10))
        .await
        .unwrap();
    let r2 = read_until_end_marker(&mut client).await.unwrap();
    assert!(r2.windows(9).any(|w| w == b"recovered"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_upstream_failure_a2_streaming_closes_client() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = up.accept().await.unwrap();
        drop(s);
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    let mut eof_buf = [0u8; 8];
    assert_eq!(client.read(&mut eof_buf).await.unwrap(), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_upstream_failure_b_zero_response_bytes_no_replay() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_c = conns.clone();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
            conns_c.fetch_add(1, Ordering::SeqCst);
            s.write_all(&HELLO).await.unwrap();
            let _r = read_until_end_marker(&mut s).await.unwrap();
            drop(s); // close with 0 response bytes
        }
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-1", 10))
        .await
        .unwrap();
    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    let mut eof_buf = [0u8; 8];
    assert_eq!(client.read(&mut eof_buf).await.unwrap(), 0);
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "no auto-replay allowed; reply={}",
        String::from_utf8_lossy(&r)
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_upstream_failure_c_partial_header_zero_client_sent_no_replay() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_c = conns.clone();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
            conns_c.fetch_add(1, Ordering::SeqCst);
            s.write_all(&HELLO).await.unwrap();
            let _r = read_until_end_marker(&mut s).await.unwrap();
            // Send partial HTTP header without \r\n\r\n, then close
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n").await.unwrap();
            drop(s);
        }
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-1", 10))
        .await
        .unwrap();
    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    let mut eof_buf = [0u8; 8];
    assert_eq!(client.read(&mut eof_buf).await.unwrap(), 0);
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "no auto-replay allowed; reply={}",
        String::from_utf8_lossy(&r)
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_upstream_failure_d_after_client_bytes_sent_including_ping_no_call_exception() {
    for send_ping_only in [false, true] {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let conns_c = conns.clone();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = up.accept().await {
                conns_c.fetch_add(1, Ordering::SeqCst);
                s.write_all(&HELLO).await.unwrap();
                let _r = read_until_end_marker(&mut s).await.unwrap();
                if send_ping_only {
                    s.write_all(&PING).await.unwrap();
                } else {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
                        .await
                        .unwrap();
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                drop(s);
            }
        });

        let rules = make_rule_engine("[defaults]\n");
        let routing = RoutingConfig {
            unknown_version_policy: UnknownVersionPolicy::Fallback,
            fallback_upstream: Some(up_addr),
            routes: vec![],
        };
        let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        read_exact_hello(&mut client).await;

        client
            .write_all(&build_xml_post("DevDepot_commitObjects", Some("8.3.22.1"), "repo", "ONE-1", 10))
            .await
            .unwrap();

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert!(
            !received.windows(14).any(|w| w == b"call_exception"),
            "must NOT inject crs:call_exception once client_response_bytes_sent >= 1 (send_ping_only={send_ping_only})"
        );
        if send_ping_only {
            assert_eq!(received, PING);
        } else {
            assert!(received.ends_with(b"partial"));
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1, "no auto-replay allowed");

        shutdown.intake_cancel.cancel();
        shutdown.session_cancel.cancel();
    }
}

#[tokio::test]
async fn test_read_timeout_expiry_without_half_close_ignores_long_half_close_grace() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let _ = s.write_all(&build_http_response(b"too-late")).await;
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 120;
        cfg.server.upstream_read_timeout_ms = 120;
        cfg.server.half_close_grace_ms = 3000;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let start = std::time::Instant::now();
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "must expire at read_timeout_ms (120ms), not half_close_grace_ms (3000ms)"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_half_close_grace_expiry_on_stalled_upstream() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 100;
        cfg.server.upstream_read_timeout_ms = 100;
        cfg.server.half_close_grace_ms = 150;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_protocol_rejection_zero_upstream_connections() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    // Conflicting Content-Type headers -> crs:call_exception, 0 upstream connections, close client
    let bad_req = b"POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\n\r\n";
    client.write_all(bad_req).await.unwrap();
    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    let mut eof = [0u8; 8];
    assert_eq!(client.read(&mut eof).await.unwrap(), 0);
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_connect_upstream_fragmented_hello() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        for &b in &HELLO {
            s.write_all(&[b]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _r = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&build_http_response(b"frag-hello-ok")).await.unwrap();
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(13).any(|w| w == b"frag-hello-ok"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_partial_client_header_triggers_read_timeout_not_idle_timeout() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 120;
        cfg.server.idle_timeout_ms = 5000;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let start = std::time::Instant::now();
    client.write_all(b"POST / HTTP/1.1\r\n").await.unwrap();
    let mut buf = [0u8; 64];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(n, 0, "partial header timeout must close client");
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "must time out at read_timeout_ms (120ms), not idle_timeout_ms (5000ms)"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_malformed_xml_preamble_zero_upstream_connections() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let xml = b"<?xml version=\"1.0\"?><crs:call alias=\"repo\"/>";
    let mut pkt = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
        xml.len()
    )
    .into_bytes();
    pkt.extend_from_slice(xml);
    pkt.extend_from_slice(&END_MARKER);
    client.write_all(&pkt).await.unwrap();

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    let mut eof = [0u8; 8];
    assert_eq!(client.read(&mut eof).await.unwrap(), 0);
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[test]
fn test_semantic_duplicate_exact_routes_rejected() {
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Reject,
        fallback_upstream: None,
        routes: vec![
            RouteConfig {
                name: "r1".into(),
                match_type: MatchType::Exact,
                pattern: "8.3".into(),
                upstream: addr("127.0.0.1:9001"),
            },
            RouteConfig {
                name: "r2".into(),
                match_type: MatchType::Exact,
                pattern: "8.3.0.0".into(),
                upstream: addr("127.0.0.1:9002"),
            },
        ],
    };
    assert!(ConfigRouteDispatcher::from_config(&routing).is_err());
}

#[tokio::test]
async fn test_buffered_partial_header_after_ping_triggers_read_timeout() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 120;
        cfg.server.idle_timeout_ms = 5000;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let start = std::time::Instant::now();
    // Send PING + partial "PO" in one TCP write so "PO" is already in FrameReader.buf
    let mut combined = PING.to_vec();
    combined.extend_from_slice(b"PO");
    client.write_all(&combined).await.unwrap();
    let mut buf = [0u8; 64];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(n, 0, "buffered partial header timeout must close client");
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "buffered partial header must time out at read_timeout_ms (120ms), not idle_timeout_ms (5000ms)"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_independent_half_close_grace_shorter_than_read_timeout() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 800;
        cfg.server.upstream_read_timeout_ms = 800;
        cfg.server.half_close_grace_ms = 120;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let start = std::time::Instant::now();
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    assert!(
        start.elapsed() < Duration::from_millis(450),
        "half_close_grace_ms (120ms) must bound stalled upstream even when read_timeout_ms=800ms"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_pipelined_client_data_does_not_reset_upstream_read_timeout() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 250;
        cfg.server.upstream_read_timeout_ms = 250;
        cfg.server.half_close_grace_ms = 250;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let start = std::time::Instant::now();
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();

    // Send pipelined PING at 150ms while upstream is stalled: must NOT reset upstream 250ms deadline (150+250=400ms > 340ms).
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = client.write_all(&PING).await;

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    assert!(
        start.elapsed() < Duration::from_millis(340),
        "client peek must not extend upstream read_timeout_ms (elapsed={:?})",
        start.elapsed()
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_malformed_full_xml_trailing_bang_zero_upstream() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
        }
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let xml = b"<?xml version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"><crs:params><crs:comment>ONE-1</crs:comment></crs:params></crs:call><!trailing>";
    let mut pkt = format!(
        "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
        xml.len()
    )
    .into_bytes();
    pkt.extend_from_slice(xml);
    pkt.extend_from_slice(&END_MARKER);
    client.write_all(&pkt).await.unwrap();

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(14).any(|w| w == b"call_exception"));
    assert_eq!(up_conns.load(Ordering::SeqCst), 0);

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_streaming_upstream_write_timeout_sends_call_exception() {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.bind(addr("127.0.0.1:0")).unwrap();
    let up = sock.listen(16).unwrap();
    let up_addr = up.local_addr().unwrap();
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_conns_c = up_conns.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
            up_conns_c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = s.write_all(&HELLO).await;
                // Deliberately never read from `s` so TCP send buffer fills and upstream write stalls
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.write_timeout_ms = 120;
        cfg.server.read_timeout_ms = 5000;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let start = std::time::Instant::now();
    let payload = vec![b'Z'; 160 * 1024];
    let pkt = build_octet_post(&payload);
    let _ = client.write_all(&pkt).await;

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(
        r.windows(14).any(|w| w == b"call_exception"),
        "upstream write timeout during streaming must emit crs:call_exception"
    );
    assert!(start.elapsed() < Duration::from_millis(600));
    let mut eof = [0u8; 8];
    assert_eq!(client.read(&mut eof).await.unwrap(), 0);
    assert_eq!(up_conns.load(Ordering::SeqCst), 1, "no auto-replay allowed");

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_progressing_fragmented_header_crossing_idle_and_probe() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&build_http_response(b"frag-hdr-ok")).await.unwrap();
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.idle_timeout_ms = 120;
        cfg.server.client_probe_interval_ms = 70;
        cfg.server.read_timeout_ms = 100;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let pkt = build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0);
    let hdr_end = pkt.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let h1 = 10;
    let h2 = hdr_end - 8;

    client.write_all(&pkt[..h1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    client.write_all(&pkt[h1..h2]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(70)).await; // 130ms total > idle(120ms) and > probe(70ms)
    client.write_all(&pkt[h2..]).await.unwrap();

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(
        r.starts_with(b"HTTP/"),
        "no unwanted PING probe should be emitted during progressing header; got {:?}",
        &r[..r.len().min(16)]
    );
    assert!(
        r.windows(11).any(|w| w == b"frag-hdr-ok"),
        "progressing fragmented header must reset read_timeout and suspend idle/probe"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_half_close_grace_longer_than_read_timeout_succeeds() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.write_all(&build_http_response(b"grace-ok")).await.unwrap();
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 100;
        cfg.server.upstream_read_timeout_ms = 100;
        cfg.server.half_close_grace_ms = 400;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let r = read_until_end_marker(&mut client).await.unwrap();
    assert!(r.windows(8).any(|w| w == b"grace-ok"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_read_timeout_after_forwarded_ping_uses_read_timeout_not_half_close_grace() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = up.accept().await.unwrap();
        s.write_all(&HELLO).await.unwrap();
        let _r = read_until_end_marker(&mut s).await.unwrap();
        s.write_all(&PING).await.unwrap();
        // Stall after PING: client_response_bytes_sent >= 1, so read_timeout_ms (100ms) applies, not half_close_grace_ms (1500ms)
        tokio::time::sleep(Duration::from_millis(700)).await;
    });

    let rules = make_rule_engine("[defaults]\n");
    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(up_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |cfg| {
        cfg.server.read_timeout_ms = 100;
        cfg.server.upstream_read_timeout_ms = 100;
        cfg.server.half_close_grace_ms = 1500;
    })
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;
    let start = std::time::Instant::now();
    client
        .write_all(&build_xml_post("DevDepot_getObjects", Some("8.3.22.1"), "repo", "", 0))
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, PING);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "after forwarded PING, read_timeout_ms (100ms) must apply instead of half_close_grace_ms (1500ms)"
    );

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
}

#[tokio::test]
async fn test_m18_xml_declaration_cases_zero_upstream() {
    let cases: [&[u8]; 9] = [
        b"<?xml?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"/>",
        b"<?xml version=\"bogus\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"/>",
        b"<?xml version=\"1.0\" version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"/>",
        b"<?xml version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"/><?xml version=\"1.0\"?>",
        b"<?xml version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"><crs:params><crs:comment>ONE-1</crs:comment><crs:data><?xml version=\"1.0\"?></crs:data></crs:params></crs:call>",
        b"<?XML version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"/>",
        b"<?XmL version=\"1.0\"?><crs:call name=\"DevDepot_commitObjects\" alias=\"repo\" version=\"8.3.22.1\"/>",
        b"<?XML version=\"1.0\"?><crs:call name=\"OtherMethod\" alias=\"repo\" version=\"8.3.22.1\"/>",
        b"<?XmL version=\"1.0\"?><crs:call name=\"OtherMethod\" alias=\"repo\" version=\"8.3.22.1\"/>",
    ];

    for xml in cases {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let up_conns = Arc::new(AtomicUsize::new(0));
        let up_conns_c = up_conns.clone();
        tokio::spawn(async move {
            while let Ok((_s, _)) = up.accept().await {
                up_conns_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let rules = make_rule_engine("[defaults]\n");
        let routing = RoutingConfig {
            unknown_version_policy: UnknownVersionPolicy::Fallback,
            fallback_upstream: Some(up_addr),
            routes: vec![],
        };
        let (proxy_addr, shutdown, _h) = start_test_proxy(routing, rules, |_| {}).await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        read_exact_hello(&mut client).await;

        let mut pkt = format!(
            "POST / HTTP/1.1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n",
            xml.len()
        )
        .into_bytes();
        pkt.extend_from_slice(xml);
        pkt.extend_from_slice(&END_MARKER);
        client.write_all(&pkt).await.unwrap();

        let r = read_until_end_marker(&mut client).await.unwrap();
        assert!(
            r.windows(14).any(|w| w == b"call_exception"),
            "M-18 XML decl case must return crs:call_exception: {}",
            String::from_utf8_lossy(xml)
        );
        let mut eof = [0u8; 8];
        assert_eq!(
            client.read(&mut eof).await.unwrap(),
            0,
            "proxy must close client TCP connection after crs:call_exception before shutdown"
        );
        assert_eq!(up_conns.load(Ordering::SeqCst), 0);

        shutdown.intake_cancel.cancel();
        shutdown.session_cancel.cancel();
    }
}

#[tokio::test]
async fn test_echo_probe_forwards_20_byte_echo_and_keeps_session_alive() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.unwrap();
        sock.write_all(&HELLO).await.unwrap();
        let mut probe_buf = [0u8; 20];
        sock.read_exact(&mut probe_buf).await.unwrap();
        assert_eq!(&probe_buf[..4], &[0x22, 0x48, 0x55, 0xB5]);
        sock.write_all(&probe_buf).await.unwrap();

        let mut ctrl_buf = [0u8; 32];
        sock.read_exact(&mut ctrl_buf).await.unwrap();
        assert_eq!(&ctrl_buf[..4], &[0x23, 0x49, 0x56, 0xB6]);

        let req = read_until_end_marker(&mut sock).await.unwrap();
        assert!(String::from_utf8_lossy(&req).contains("DevDepot_depotInfo"));
        sock.write_all(&build_http_response(b"<crs:ok/>"))
            .await
            .unwrap();
    });

    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(upstream_addr),
        routes: vec![RouteConfig {
            name: "v27".into(),
            match_type: MatchType::Prefix,
            pattern: "8.3.27.*".into(),
            upstream: upstream_addr,
        }],
    };
    let (proxy_addr, shutdown, _server_task) =
        start_test_proxy(routing, Arc::new(RuleEngine::empty()), |_| {}).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let probe: [u8; 20] = [
        0x22, 0x48, 0x55, 0xB5, 0xD2, 0x72, 0x90, 0x63, 0x1E, 0x93, 0xE4, 0x47, 0x91, 0x7E, 0x20,
        0x84, 0x20, 0x7E, 0x91, 0xFA,
    ];
    let t0 = std::time::Instant::now();
    client.write_all(&probe).await.unwrap();
    let mut echo = [0u8; 20];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut echo))
        .await
        .expect("echo probe should return promptly without waiting for END_MARKER")
        .unwrap();
    assert_eq!(echo, probe);
    assert!(t0.elapsed() < Duration::from_millis(500));

    let post = build_xml_post(
        "DevDepot_depotInfo",
        Some("8.3.27.2130"),
        "repo",
        "comment",
        0,
    );
    // Also send a 32-byte 23 49 56 B6 one-way control frame before POST
    let mut ctrl = [0u8; 32];
    ctrl[..4].copy_from_slice(&[0x23, 0x49, 0x56, 0xB6]);
    ctrl[4..8].copy_from_slice(&32u32.to_be_bytes());
    client.write_all(&ctrl).await.unwrap();
    client.write_all(&post).await.unwrap();
    let resp = read_until_end_marker(&mut client).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("<crs:ok/>"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
    let _ = upstream_task.await;
}

#[tokio::test]
async fn test_non_echo_224855b5_prefix_forwards_one_way_before_post() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let session_prefix: [u8; 20] = [
        0x22, 0x48, 0x55, 0xB5, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    ];

    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.unwrap();
        sock.write_all(&HELLO).await.unwrap();

        let mut prefix_buf = [0u8; 20];
        sock.read_exact(&mut prefix_buf).await.unwrap();
        assert_eq!(prefix_buf, session_prefix);

        let req = read_until_end_marker(&mut sock).await.unwrap();
        assert!(String::from_utf8_lossy(&req).contains("DevDepot_depotInfo"));
        sock.write_all(&build_http_response(b"<crs:ok/>"))
            .await
            .unwrap();
    });

    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(upstream_addr),
        routes: vec![RouteConfig {
            name: "v27".into(),
            match_type: MatchType::Prefix,
            pattern: "8.3.27.*".into(),
            upstream: upstream_addr,
        }],
    };
    let (proxy_addr, shutdown, _server_task) =
        start_test_proxy(routing, Arc::new(RuleEngine::empty()), |_| {}).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let post = build_xml_post(
        "DevDepot_depotInfo",
        Some("8.3.27.2130"),
        "repo",
        "comment",
        0,
    );
    let t0 = std::time::Instant::now();
    client.write_all(&session_prefix).await.unwrap();
    client.write_all(&post).await.unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(1), read_until_end_marker(&mut client))
        .await
        .expect("non-echo 224855B5 prefix must not stall for 30s echo timeout")
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("<crs:ok/>"));
    assert!(t0.elapsed() < Duration::from_secs(1));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
    let _ = upstream_task.await;
}

#[tokio::test]
async fn test_slow_upstream_response_uses_upstream_read_timeout_not_client_read_timeout() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream_listener.accept().await.unwrap();
        sock.write_all(&HELLO).await.unwrap();
        let req = read_until_end_marker(&mut sock).await.unwrap();
        assert!(String::from_utf8_lossy(&req).contains("DevDepot_updateInfo"));
        // Sleep longer than read_timeout_ms (80ms) but shorter than upstream_read_timeout_ms (1000ms)
        tokio::time::sleep(Duration::from_millis(250)).await;
        sock.write_all(&build_http_response(b"<crs:ok/>"))
            .await
            .unwrap();
    });

    let routing = RoutingConfig {
        unknown_version_policy: UnknownVersionPolicy::Fallback,
        fallback_upstream: Some(upstream_addr),
        routes: vec![],
    };
    let (proxy_addr, shutdown, _server_task) =
        start_test_proxy(routing, Arc::new(RuleEngine::empty()), |cfg| {
            cfg.server.read_timeout_ms = 80;
            cfg.server.upstream_read_timeout_ms = 1000;
        })
        .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    read_exact_hello(&mut client).await;

    let post = build_xml_post(
        "DevDepot_updateInfo",
        Some("8.3.27.2130"),
        "repo",
        "",
        0,
    );
    client.write_all(&post).await.unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(2), read_until_end_marker(&mut client))
        .await
        .expect("slow crserver response within upstream_read_timeout_ms must succeed")
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("<crs:ok/>"));

    shutdown.intake_cancel.cancel();
    shutdown.session_cancel.cancel();
    let _ = upstream_task.await;
}
