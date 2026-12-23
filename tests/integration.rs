use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use homerelay::config::{parse_psk_hex, ClientConfig, ServerConfig};
use homerelay::crypto::{client_handshake, server_handshake, ReplayCache};
use homerelay::led::{LedController, LedMode};
use homerelay::metrics::Metrics;
use homerelay::policy::is_public_global_ip;
use homerelay::protocol::{write_frame, FrameType, MAX_HANDSHAKE_FRAME_LEN};
use homerelay::session::{run_client, run_server};
use homerelay::socks5::{
    CMD_BIND, CMD_UDP_ASSOCIATE, REP_CMD_NOT_SUPPORTED, REP_NOT_ALLOWED, REP_SUCCEEDED,
};

fn test_psk() -> zeroize::Zeroizing<[u8; 32]> {
    parse_psk_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("valid test psk")
}

fn wrong_psk() -> zeroize::Zeroizing<[u8; 32]> {
    parse_psk_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        .expect("valid wrong psk")
}

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// 用例 1：正确 PSK 握手、READY/ACK 确认与字节精确回环转发。
#[tokio::test]
async fn e2e_correct_psk_and_byte_exact_transfer() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).await.unwrap();
        s.write_all(&buf[..n]).await.unwrap();
    });

    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let psk = test_psk();
    let (tx, rx) = watch::channel(false);

    let srv_cfg = ServerConfig {
        tunnel_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tunnel_port),
        socks5_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), socks_port),
        allow_non_loopback_socks5: false,
        socks5_auth: None,
        psk_file: "/dev/null".into(),
        worker_threads: 2,
        max_business_streams: 16,
        relay_buffer_bytes: 8192,
        yamux_recv_window_cap: 5 * 1024 * 1024,
        heartbeat_interval_secs: 15,
        heartbeat_timeout_secs: 10,
        handshake_timeout_secs: 5,
        socks5_timeout_secs: 5,
        stream_open_timeout_secs: 5,
        max_unauth_conns: 8,
        status_listen: None,
        log_level: "warn".into(),
    };
    let cli_cfg = ClientConfig {
        server_addr: format!("127.0.0.1:{tunnel_port}"),
        psk_file: "/dev/null".into(),
        worker_threads: 2,
        max_business_streams: 16,
        relay_buffer_bytes: 8192,
        yamux_recv_window_cap: 5 * 1024 * 1024,
        heartbeat_interval_secs: 15,
        heartbeat_timeout_secs: 10,
        handshake_timeout_secs: 5,
        dns_timeout_secs: 3,
        connect_timeout_secs: 3,
        max_dns_jobs: 8,
        led_enabled: false,
        led_root: "/nonexistent/leds".into(),
        // 仅在隔离测试中显式允许回环 echo 地址
        allow_private_cidrs: vec![format!("{}/32", echo_addr.ip())],
        allow_domains: vec![],
        max_new_connections_per_minute: 0,
        max_bytes_per_second: 0,
        status_listen: None,
        log_level: "warn".into(),
    };

    let srv_metrics = Metrics::new();
    let cli_metrics = Metrics::new();
    let led = LedController::new(&cli_cfg.led_root, false);

    let srv_h = tokio::spawn(run_server(
        srv_cfg,
        psk.clone(),
        None,
        srv_metrics.clone(),
        rx.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cli_h = tokio::spawn(run_client(
        cli_cfg,
        psk,
        cli_metrics.clone(),
        led,
        rx.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut app = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    // 协商 NO AUTH
    app.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    app.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [0x05, 0x00]);

    // 发送 CONNECT + 粘包应用首字节
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match echo_addr.ip() {
        IpAddr::V4(v4) => req.extend_from_slice(&v4.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    let payload = b"hello-homerelay-coalesced!";
    app.write_all(&req).await.unwrap();
    app.write_all(payload).await.unwrap();

    let mut rep = [0u8; 10];
    app.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], REP_SUCCEEDED);

    let mut got = vec![0u8; payload.len()];
    app.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, payload);

    let _ = tx.send(true);
    let _ = echo_task.await;
    let _ = srv_h.await;
    let _ = cli_h.await;
}

/// 用例 2：错误 PSK 与非法超大帧长度拒绝。
#[tokio::test]
async fn handshake_rejects_wrong_psk_and_oversized_frame() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let psk = test_psk();
    let cache = std::sync::Arc::new(ReplayCache::new(64));

    let srv = tokio::spawn({
        let psk = psk.clone();
        let cache = cache.clone();
        async move {
            let (mut s, _) = listener.accept().await.unwrap();
            server_handshake(&mut s, &psk, &cache).await.is_err()
        }
    });

    let mut cli = TcpStream::connect(addr).await.unwrap();
    let bad = client_handshake(&mut cli, &wrong_psk()).await;
    assert!(bad.is_err());
    assert!(srv.await.unwrap());

    // 测试超大握手帧被拒绝
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn({
        let psk = psk.clone();
        async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            server_handshake(&mut s, &psk, &cache).await.is_err()
        }
    });
    let mut raw = TcpStream::connect(addr2).await.unwrap();
    let over = (MAX_HANDSHAKE_FRAME_LEN + 10) as u16;
    raw.write_all(&[FrameType::Handshake as u8]).await.unwrap();
    raw.write_all(&over.to_be_bytes()).await.unwrap();
    raw.flush().await.unwrap();
    assert!(srv2.await.unwrap());
}

/// 用例 3：SOCKS5 不支持命令 (BIND / UDP ASSOCIATE) 返回 0x07。
#[tokio::test]
async fn socks5_rejects_unsupported_commands() {
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let (tx, rx) = watch::channel(false);

    let srv_cfg = ServerConfig {
        tunnel_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tunnel_port),
        socks5_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), socks_port),
        allow_non_loopback_socks5: false,
        socks5_auth: None,
        psk_file: "/dev/null".into(),
        worker_threads: 1,
        max_business_streams: 4,
        relay_buffer_bytes: 4096,
        yamux_recv_window_cap: 5 * 1024 * 1024,
        heartbeat_interval_secs: 15,
        heartbeat_timeout_secs: 10,
        handshake_timeout_secs: 5,
        socks5_timeout_secs: 5,
        stream_open_timeout_secs: 5,
        max_unauth_conns: 4,
        status_listen: None,
        log_level: "warn".into(),
    };
    let srv_h = tokio::spawn(run_server(srv_cfg, test_psk(), None, Metrics::new(), rx));
    tokio::time::sleep(Duration::from_millis(80)).await;

    for cmd in [CMD_BIND, CMD_UDP_ASSOCIATE] {
        let mut app = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
        app.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        app.read_exact(&mut m).await.unwrap();
        app.write_all(&[0x05, cmd, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        app.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], REP_CMD_NOT_SUPPORTED);
    }

    let _ = tx.send(true);
    let _ = srv_h.await;
}

/// 用例 5：默认出站策略拒绝私网/回环/元数据/IPv4-mapped IPv6，并放行合法公网。
#[test]
fn policy_blocks_private_and_mapped_ipv6() {
    assert!(!is_public_global_ip("127.0.0.1".parse().unwrap()));
    assert!(!is_public_global_ip("192.168.1.1".parse().unwrap()));
    assert!(!is_public_global_ip("10.0.0.1".parse().unwrap()));
    assert!(!is_public_global_ip("169.254.169.254".parse().unwrap()));
    assert!(!is_public_global_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_public_global_ip("1.1.1.1".parse().unwrap()));
    let _ = REP_NOT_ALLOWED;
    let _ = write_frame::<TcpStream>;
}

/// 用例 9：假 sysfs LED 文件状态切换与缺失路径不崩溃。
#[test]
fn led_controller_handles_fake_and_missing_sysfs() {
    let base = std::env::temp_dir().join(format!("homerelay-led-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    for name in [
        "onecloud:red:alive",
        "onecloud:blue:alive",
        "onecloud:green:alive",
    ] {
        std::fs::create_dir_all(base.join(name)).unwrap();
        std::fs::write(base.join(name).join("brightness"), "0\n").unwrap();
    }

    let led = LedController::new(&base, true);
    led.set_mode(LedMode::Offline);
    led.apply_once();
    assert_eq!(
        std::fs::read_to_string(base.join("onecloud:red:alive/brightness"))
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(
        std::fs::read_to_string(base.join("onecloud:blue:alive/brightness"))
            .unwrap()
            .trim(),
        "0"
    );

    led.set_mode(LedMode::Ready);
    led.mark_activity();
    led.apply_once();
    assert_eq!(
        std::fs::read_to_string(base.join("onecloud:blue:alive/brightness"))
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(
        std::fs::read_to_string(base.join("onecloud:green:alive/brightness"))
            .unwrap()
            .trim(),
        "1"
    );

    let _ = std::fs::remove_dir_all(&base);

    // 缺失路径应优雅禁用而不 panic
    let missing = LedController::new(&base.join("does-not-exist"), true);
    missing.set_mode(LedMode::Ready);
    missing.apply_once();
}

/// 用例 10：状态 JSON 不包含密钥且结构合法。
#[test]
fn status_json_redacts_secrets_and_reports_fields() {
    let m = Metrics::new();
    m.set_generation(3);
    m.add_bytes_up(128);
    m.add_bytes_down(512);
    let json = m.to_status_json();
    assert!(json.contains("\"session_generation\":3"));
    assert!(json.contains("\"bytes_up\":128"));
    assert!(json.contains("\"bytes_down\":512"));
    assert!(!json.contains("0123456789abcdef"));
}
