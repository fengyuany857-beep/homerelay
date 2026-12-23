use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use homerelay::config::{parse_psk_hex, ClientConfig, ServerConfig};
use homerelay::led::LedController;
use homerelay::metrics::{Metrics, SessionState};
use homerelay::protocol::{TargetAddr, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use homerelay::session::{run_client, run_server};
use homerelay::socks5::{REP_GENERAL_FAILURE, REP_NOT_ALLOWED, REP_SUCCEEDED};

fn test_psk() -> zeroize::Zeroizing<[u8; 32]> {
    parse_psk_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("valid test psk")
}

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn wait_port_open(port: u16, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_ready(metrics: &Metrics, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if metrics.state() == SessionState::Ready && metrics.generation() >= 1 {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn server_cfg(tunnel_port: u16, socks_port: u16) -> ServerConfig {
    ServerConfig {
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
        socks5_timeout_secs: 3,
        stream_open_timeout_secs: 3,
        max_unauth_conns: 8,
        status_listen: None,
        log_level: "warn".into(),
    }
}

fn client_cfg(server_port: u16, allow_private_cidrs: Vec<String>) -> ClientConfig {
    ClientConfig {
        server_addr: format!("127.0.0.1:{server_port}"),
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
        allow_private_cidrs,
        allow_domains: vec![],
        max_new_connections_per_minute: 0,
        max_bytes_per_second: 0,
        status_listen: None,
        log_level: "warn".into(),
    }
}

async fn echo_accept_loop(listener: TcpListener) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            break;
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        if sock.flush().await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

async fn spawn_echo_v4() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (addr, tokio::spawn(echo_accept_loop(listener)))
}

async fn spawn_dual_echo_same_port() -> (SocketAddr, SocketAddr, JoinHandle<()>) {
    for _ in 0..64 {
        let l4 = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(_) => continue,
        };
        let a4 = l4.local_addr().unwrap();
        let Ok(l6) = TcpListener::bind(("::1", a4.port())).await else {
            continue;
        };
        let a6 = l6.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            tokio::select! {
                _ = echo_accept_loop(l4) => {}
                _ = echo_accept_loop(l6) => {}
            }
        });
        return (a4, a6, handle);
    }
    panic!("could not bind dual-stack loopback echo on the same port");
}

struct TestEnv {
    socks_port: u16,
    cli_metrics: std::sync::Arc<Metrics>,
    cli_shutdown: watch::Sender<bool>,
    srv_shutdown: watch::Sender<bool>,
    cli_handle: JoinHandle<io::Result<()>>,
    srv_handle: JoinHandle<io::Result<()>>,
}

async fn start_env(srv_cfg: ServerConfig, cli_cfg: ClientConfig) -> TestEnv {
    let tunnel_port = srv_cfg.tunnel_listen.port();
    let socks_port = srv_cfg.socks5_listen.port();
    let psk = test_psk();
    let srv_metrics = Metrics::new();
    let (srv_sd_tx, srv_sd_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(run_server(
        srv_cfg,
        psk.clone(),
        None,
        srv_metrics,
        srv_sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);
    let cli_metrics = Metrics::new();
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_handle = tokio::spawn(run_client(
        cli_cfg,
        psk,
        cli_metrics.clone(),
        led,
        cli_sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, Duration::from_secs(3)).await);
    TestEnv {
        socks_port,
        cli_metrics,
        cli_shutdown: cli_sd_tx,
        srv_shutdown: srv_sd_tx,
        cli_handle,
        srv_handle,
    }
}

async fn shutdown_env(env: TestEnv) {
    let _ = env.cli_shutdown.send(true);
    let _ = env.srv_shutdown.send(true);
    let _ = timeout(Duration::from_secs(3), env.cli_handle).await;
    let _ = timeout(Duration::from_secs(3), env.srv_handle).await;
}

fn encode_socks5_connect(addr: &TargetAddr, port: u16) -> Vec<u8> {
    let mut out = vec![0x05, 0x01, 0x00];
    match addr {
        TargetAddr::Ipv4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        TargetAddr::Ipv6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
        TargetAddr::Domain(host) => {
            out.push(ATYP_DOMAIN);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

async fn read_socks5_reply<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<u8> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad socks5 reply version",
        ));
    }
    let rep = hdr[1];
    match hdr[3] {
        ATYP_IPV4 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply atyp {other}"),
            ));
        }
    }
    Ok(rep)
}

async fn socks_connect_target(socks_port: u16, target: &TargetAddr, port: u16) -> (TcpStream, u8) {
    let mut app = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .expect("socks tcp connect");
    app.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    app.flush().await.unwrap();
    let mut method = [0u8; 2];
    app.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);
    app.write_all(&encode_socks5_connect(target, port))
        .await
        .unwrap();
    app.flush().await.unwrap();
    let rep = timeout(Duration::from_secs(3), read_socks5_reply(&mut app))
        .await
        .expect("socks reply timeout")
        .expect("socks reply");
    (app, rep)
}

async fn echo_roundtrip(
    socks_port: u16,
    target: &TargetAddr,
    port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let (mut app, rep) = socks_connect_target(socks_port, target, port).await;
    if rep != REP_SUCCEEDED {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("socks5 connect rejected rep={rep}"),
        ));
    }
    app.write_all(payload).await?;
    app.flush().await?;
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), app.read_exact(&mut got))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "echo read timed out"))??;
    Ok(got)
}

#[tokio::test]
async fn allowlist_allows_only_matching_domains_and_blocks_ip_literals() {
    let (echo4, echo6, echo_task) = spawn_dual_echo_same_port().await;
    let port = echo4.port();
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let mut cli_cfg = client_cfg(
        tunnel_port,
        vec![format!("{}/32", echo4.ip()), format!("{}/128", echo6.ip())],
    );
    cli_cfg.allow_domains = vec!["example.com".into(), "localhost".into()];
    let env = start_env(server_cfg(tunnel_port, socks_port), cli_cfg).await;

    // 合法对照：白名单内的域名（DNS 解析前通过白名单）可正常出站。
    let payload = b"allowlist-ok";
    let got = echo_roundtrip(
        env.socks_port,
        &TargetAddr::Domain("localhost".into()),
        port,
        payload,
    )
    .await
    .expect("whitelisted domain should succeed");
    assert_eq!(got, payload);

    // IP 字面量在白名单启用时一律拒绝，即使该 IP 在 allow_private_cidrs 内。
    let (_s, rep) = socks_connect_target(
        env.socks_port,
        &TargetAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
        port,
    )
    .await;
    assert_eq!(rep, REP_NOT_ALLOWED);
    let (_s, rep) =
        socks_connect_target(env.socks_port, &TargetAddr::Ipv6(Ipv6Addr::LOCALHOST), port).await;
    assert_eq!(rep, REP_NOT_ALLOWED);

    // 白名单外/相似域与以域名字段携带的 IP 字面量都在 DNS 前拒绝。
    for host in [
        "evil-example.com",
        "example.com.evil.com",
        "example.org",
        "127.0.0.1",
    ] {
        let (_s, rep) =
            socks_connect_target(env.socks_port, &TargetAddr::Domain(host.into()), port).await;
        assert_eq!(rep, REP_NOT_ALLOWED, "host {host} should be rejected");
    }

    shutdown_env(env).await;
    echo_task.abort();
}

#[tokio::test]
async fn empty_allowlist_keeps_existing_behavior() {
    let (echo, echo_task) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let cli_cfg = client_cfg(tunnel_port, vec![format!("{}/32", echo.ip())]);
    let env = start_env(server_cfg(tunnel_port, socks_port), cli_cfg).await;

    let payload = b"default-behavior";
    let got = echo_roundtrip(
        env.socks_port,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        echo.port(),
        payload,
    )
    .await
    .expect("empty allowlist must leave IP outbound behavior unchanged");
    assert_eq!(got, payload);

    shutdown_env(env).await;
    echo_task.abort();
}

#[tokio::test]
async fn connection_rate_limit_rejects_excess_without_queueing() {
    let (echo, echo_task) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let mut cli_cfg = client_cfg(tunnel_port, vec![format!("{}/32", echo.ip())]);
    cli_cfg.max_new_connections_per_minute = 1;
    let env = start_env(server_cfg(tunnel_port, socks_port), cli_cfg).await;

    let payload = b"first-ok";
    let got = echo_roundtrip(
        env.socks_port,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        echo.port(),
        payload,
    )
    .await
    .expect("first connection within rate limit should succeed");
    assert_eq!(got, payload);

    let started = Instant::now();
    let (_app, rep) = socks_connect_target(
        env.socks_port,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        echo.port(),
    )
    .await;
    assert_eq!(rep, REP_GENERAL_FAILURE);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(env.cli_metrics.rejected_streams() >= 1);

    shutdown_env(env).await;
    echo_task.abort();
}

#[tokio::test]
async fn byte_rate_limit_throttles_bidirectional_relay_without_data_loss() {
    let (echo, echo_task) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let mut cli_cfg = client_cfg(tunnel_port, vec![format!("{}/32", echo.ip())]);
    // 双向共享 4096 B/s：上行 4096 B 消耗初始突发，回程 4096 B 需等待约 1 秒。
    cli_cfg.max_bytes_per_second = 4096;
    let env = start_env(server_cfg(tunnel_port, socks_port), cli_cfg).await;

    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let started = Instant::now();
    let got = echo_roundtrip(
        env.socks_port,
        &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
        echo.port(),
        &payload,
    )
    .await
    .expect("throttled echo should complete");
    let elapsed = started.elapsed();
    assert_eq!(got, payload);
    assert!(
        elapsed >= Duration::from_millis(700),
        "expected throttling delay, elapsed={elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "throttled transfer took too long: {elapsed:?}"
    );

    shutdown_env(env).await;
    echo_task.abort();
}
