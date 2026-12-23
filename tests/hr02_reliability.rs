use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config as YamuxConfig, Connection, Mode, Stream as YamuxStream};

use homerelay::config::{parse_psk_hex, ClientConfig, ServerConfig};
use homerelay::crypto::{server_handshake, NoiseTransport, ReplayCache};
use homerelay::heartbeat::{read_ctrl_msg, write_ctrl_msg};
use homerelay::io_adapter::NoiseFramedStream;
use homerelay::led::LedController;
use homerelay::metrics::{Metrics, SessionState};
use homerelay::protocol::{
    ATYP_IPV4, MSG_CTRL_PING, MSG_CTRL_PONG, MSG_STREAM_KIND_CONTROL, MSG_STREAM_KIND_PROXY,
    YAMUX_SPLIT_SEND_SIZE,
};
use homerelay::session::{run_client, run_server};
use homerelay::socks5::{read_open_reply, REP_SUCCEEDED};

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

async fn wait_until<F: FnMut() -> bool>(mut cond: F, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_ready(metrics: &Metrics, min_generation: u64, limit: Duration) -> bool {
    wait_until(
        || metrics.state() == SessionState::Ready && metrics.generation() >= min_generation,
        limit,
    )
    .await
}

fn server_cfg(
    tunnel_port: u16,
    socks_port: u16,
    hb_interval_secs: u64,
    hb_timeout_secs: u64,
    handshake_timeout_secs: u64,
    max_business_streams: usize,
) -> ServerConfig {
    ServerConfig {
        tunnel_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tunnel_port),
        socks5_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), socks_port),
        allow_non_loopback_socks5: false,
        socks5_auth: None,
        psk_file: "/dev/null".into(),
        worker_threads: 2,
        max_business_streams,
        relay_buffer_bytes: 8192,
        yamux_recv_window_cap: 5 * 1024 * 1024,
        heartbeat_interval_secs: hb_interval_secs,
        heartbeat_timeout_secs: hb_timeout_secs,
        handshake_timeout_secs,
        socks5_timeout_secs: 2,
        stream_open_timeout_secs: 2,
        max_unauth_conns: 8,
        status_listen: None,
        log_level: "warn".into(),
    }
}

fn client_cfg(
    server_port: u16,
    allow_echo_ip: IpAddr,
    hb_interval_secs: u64,
    hb_timeout_secs: u64,
    handshake_timeout_secs: u64,
    max_business_streams: usize,
) -> ClientConfig {
    ClientConfig {
        server_addr: format!("127.0.0.1:{server_port}"),
        psk_file: "/dev/null".into(),
        worker_threads: 2,
        max_business_streams,
        relay_buffer_bytes: 8192,
        yamux_recv_window_cap: 5 * 1024 * 1024,
        heartbeat_interval_secs: hb_interval_secs,
        heartbeat_timeout_secs: hb_timeout_secs,
        handshake_timeout_secs,
        dns_timeout_secs: 2,
        connect_timeout_secs: 2,
        max_dns_jobs: 8,
        led_enabled: false,
        led_root: "/nonexistent/leds".into(),
        allow_private_cidrs: vec![format!("{allow_echo_ip}/32")],
        allow_domains: vec![],
        max_new_connections_per_minute: 0,
        max_bytes_per_second: 0,
        status_listen: None,
        log_level: "warn".into(),
    }
}

async fn shutdown_task(
    tx: watch::Sender<bool>,
    handle: JoinHandle<io::Result<()>>,
) -> io::Result<()> {
    let _ = tx.send(true);
    timeout(Duration::from_secs(3), handle)
        .await
        .expect("task shutdown timed out")
        .expect("task panicked")
}

async fn spawn_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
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
    });
    (addr, handle)
}

async fn socks_connect(socks_port: u16, target: SocketAddr) -> io::Result<TcpStream> {
    let mut app = TcpStream::connect(("127.0.0.1", socks_port)).await?;
    app.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method = [0u8; 2];
    app.read_exact(&mut method).await?;
    if method != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 method negotiation failed",
        ));
    }
    let SocketAddr::V4(v4) = target else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "test target must be IPv4",
        ));
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    app.write_all(&req).await?;
    app.flush().await?;
    let mut rep = [0u8; 10];
    app.read_exact(&mut rep).await?;
    if rep[1] != REP_SUCCEEDED {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect failed rep={}", rep[1]),
        ));
    }
    Ok(app)
}

async fn socks_echo_roundtrip(
    socks_port: u16,
    target: SocketAddr,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut app = socks_connect(socks_port, target).await?;
    app.write_all(payload).await?;
    app.flush().await?;
    let mut got = vec![0u8; payload.len()];
    app.read_exact(&mut got).await?;
    Ok(got)
}

fn fake_yamux_config(max_streams: usize) -> YamuxConfig {
    let mut cfg = YamuxConfig::default();
    cfg.set_max_num_streams(max_streams);
    cfg.set_max_connection_receive_window(Some(5 * 1024 * 1024));
    cfg.set_split_send_size(YAMUX_SPLIT_SEND_SIZE);
    cfg.set_read_after_close(false);
    cfg
}

type FakeConn = Connection<Compat<NoiseFramedStream<TcpStream>>>;

enum FakeDriverEvent {
    Continue,
    Opened(YamuxStream),
    Closed,
    Error,
}

struct FakeSession {
    open_tx: mpsc::Sender<oneshot::Sender<Result<YamuxStream, ()>>>,
    _driver: JoinHandle<()>,
}

impl FakeSession {
    fn spawn(tcp: TcpStream, transport: NoiseTransport, max_streams: usize) -> Self {
        let framed = NoiseFramedStream::new(tcp, transport);
        let mut conn: FakeConn = Connection::new(
            framed.compat(),
            fake_yamux_config(max_streams),
            Mode::Server,
        );
        let (open_tx, mut open_rx) = mpsc::channel::<oneshot::Sender<Result<YamuxStream, ()>>>(32);
        let driver = tokio::spawn(async move {
            let mut pending: Option<oneshot::Sender<Result<YamuxStream, ()>>> = None;
            loop {
                if pending.is_none() {
                    if let Ok(req) = open_rx.try_recv() {
                        pending = Some(req);
                    }
                }
                let evt = std::future::poll_fn(|cx| {
                    match conn.poll_next_inbound(cx) {
                        std::task::Poll::Ready(Some(Ok(stream))) => {
                            drop(stream);
                            return std::task::Poll::Ready(FakeDriverEvent::Continue);
                        }
                        std::task::Poll::Ready(Some(Err(_))) => {
                            return std::task::Poll::Ready(FakeDriverEvent::Error);
                        }
                        std::task::Poll::Ready(None) => {
                            return std::task::Poll::Ready(FakeDriverEvent::Closed);
                        }
                        std::task::Poll::Pending => {}
                    }
                    if pending.is_some() {
                        match conn.poll_new_outbound(cx) {
                            std::task::Poll::Ready(Ok(stream)) => {
                                return std::task::Poll::Ready(FakeDriverEvent::Opened(stream));
                            }
                            std::task::Poll::Ready(Err(_)) => {
                                return std::task::Poll::Ready(FakeDriverEvent::Error);
                            }
                            std::task::Poll::Pending => {}
                        }
                    }
                    std::task::Poll::Pending
                });
                tokio::select! {
                    ev = evt => match ev {
                        FakeDriverEvent::Continue => {}
                        FakeDriverEvent::Opened(stream) => {
                            if let Some(tx) = pending.take() {
                                let _ = tx.send(Ok(stream));
                            }
                        }
                        FakeDriverEvent::Closed | FakeDriverEvent::Error => break,
                    },
                    maybe_req = open_rx.recv(), if pending.is_none() => {
                        pending = maybe_req;
                    }
                }
            }
            if let Some(tx) = pending.take() {
                let _ = tx.send(Err(()));
            }
        });
        Self {
            open_tx,
            _driver: driver,
        }
    }

    async fn open_stream(&self) -> YamuxStream {
        let (tx, rx) = oneshot::channel();
        self.open_tx.send(tx).await.expect("fake driver alive");
        timeout(Duration::from_secs(2), rx)
            .await
            .expect("open stream timeout")
            .expect("open stream reply channel")
            .expect("open stream ok")
    }
}

fn encode_proxy_open(target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(v4) = target else {
        panic!("test target must be IPv4");
    };
    let mut payload = vec![ATYP_IPV4];
    payload.extend_from_slice(&v4.ip().octets());
    payload.extend_from_slice(&v4.port().to_be_bytes());
    let mut out = vec![MSG_STREAM_KIND_PROXY];
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn spawn_fake_control(ctrl_stream: YamuxStream) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ctrl = ctrl_stream.compat();
        if ctrl.write_all(&[MSG_STREAM_KIND_CONTROL]).await.is_err() {
            return;
        }
        if ctrl.flush().await.is_err() {
            return;
        }
        let mut seq = 1u64;
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if write_ctrl_msg(&mut ctrl, MSG_CTRL_PING, seq).await.is_err() {
                break;
            }
            let res = timeout(Duration::from_secs(1), read_ctrl_msg(&mut ctrl)).await;
            match res {
                Ok(Ok((MSG_CTRL_PONG, got_seq))) if got_seq == seq => {}
                _ => break,
            }
            seq = seq.wrapping_add(1);
        }
    })
}

fn spawn_blackhole_server(listener: TcpListener) -> JoinHandle<()> {
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(512));
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let psk = psk.clone();
            let cache = cache.clone();
            tokio::spawn(async move {
                let ok = matches!(
                    timeout(
                        Duration::from_secs(2),
                        server_handshake(&mut tcp, &psk, &cache)
                    )
                    .await,
                    Ok(Ok(_))
                );
                if !ok {
                    return;
                }
                // 握手已认证但永不发送 PONG/数据，保持 TCP 打开模拟静默黑洞。
                let mut buf = [0u8; 64];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    })
}

async fn proxy_copy<R, W>(mut reader: R, mut writer: W)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn hold_blackhole(_a: TcpStream, _b: TcpStream) {
    std::future::pending::<()>().await;
}

async fn proxy_pump(
    mut client: TcpStream,
    mut upstream: TcpStream,
    mut blackhole_rx: watch::Receiver<bool>,
) {
    let mut pump = Box::pin(async {
        let (mut cr, mut cw) = tokio::io::split(&mut client);
        let (mut ur, mut uw) = tokio::io::split(&mut upstream);
        tokio::join!(proxy_copy(&mut cr, &mut uw), proxy_copy(&mut ur, &mut cw));
    });
    loop {
        tokio::select! {
            _ = &mut pump => return,
            res = blackhole_rx.changed() => {
                match res {
                    Ok(()) if *blackhole_rx.borrow() => {
                        drop(pump);
                        hold_blackhole(client, upstream).await;
                        return;
                    }
                    Ok(()) => {}
                    Err(_) => return,
                }
            }
        }
    }
}

async fn spawn_blackhole_proxy(
    upstream: SocketAddr,
) -> (SocketAddr, watch::Sender<bool>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (bh_tx, bh_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            let bh_rx = bh_rx.clone();
            let already_blackholed = *bh_rx.borrow();
            let Ok(upstream_stream) = TcpStream::connect(upstream).await else {
                continue;
            };
            let _ = client.set_nodelay(true);
            let _ = upstream_stream.set_nodelay(true);
            tokio::spawn(async move {
                if already_blackholed {
                    hold_blackhole(client, upstream_stream).await;
                } else {
                    proxy_pump(client, upstream_stream, bh_rx).await;
                }
            });
        }
    });
    (addr, bh_tx, handle)
}

struct TestEnv {
    socks_port: u16,
    srv_metrics: Arc<Metrics>,
    srv_shutdown: watch::Sender<bool>,
    srv_handle: JoinHandle<io::Result<()>>,
    cli_metrics: Arc<Metrics>,
    cli_shutdown: watch::Sender<bool>,
    cli_handle: JoinHandle<io::Result<()>>,
}

async fn start_env(
    hb_interval_secs: u64,
    hb_timeout_secs: u64,
    handshake_timeout_secs: u64,
    max_business_streams: usize,
    echo_ip: IpAddr,
) -> TestEnv {
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let psk = test_psk();
    let srv_cfg = server_cfg(
        tunnel_port,
        socks_port,
        hb_interval_secs,
        hb_timeout_secs,
        handshake_timeout_secs,
        max_business_streams,
    );
    let cli_cfg = client_cfg(
        tunnel_port,
        echo_ip,
        hb_interval_secs,
        hb_timeout_secs,
        handshake_timeout_secs,
        max_business_streams,
    );
    let srv_metrics = Metrics::new();
    let (srv_sd_tx, srv_sd_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(run_server(
        srv_cfg,
        psk.clone(),
        None,
        srv_metrics.clone(),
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
    TestEnv {
        socks_port,
        srv_metrics,
        srv_shutdown: srv_sd_tx,
        srv_handle,
        cli_metrics,
        cli_shutdown: cli_sd_tx,
        cli_handle,
    }
}

async fn shutdown_env(env: TestEnv) {
    let _ = shutdown_task(env.cli_shutdown, env.cli_handle).await;
    let _ = shutdown_task(env.srv_shutdown, env.srv_handle).await;
}

/// a. 空闲健康会话心跳正常往返，存活超过一个 timeout 周期且不误杀。
#[tokio::test]
async fn idle_healthy_session_survives_heartbeat_cycles() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_ip = echo.local_addr().unwrap().ip();
    drop(echo);
    let env = start_env(1, 1, 2, 4, echo_ip).await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);
    // 默认 liveness = interval + timeout = 2s；等待 3.2s 覆盖多个心跳周期。
    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert_eq!(env.cli_metrics.state(), SessionState::Ready);
    assert_eq!(env.cli_metrics.generation(), 1);
    assert_eq!(env.cli_metrics.active_streams(), 0);
    let json = env.cli_metrics.to_status_json();
    assert!(json.contains("\"reconnect_successes\":1"));
    assert_eq!(env.srv_metrics.state(), SessionState::Ready);
    assert_eq!(env.srv_metrics.generation(), 1);
    shutdown_env(env).await;
}

/// b. 持续业务传输期间不误杀，字节精确且会话代数不变。
#[tokio::test]
async fn continuous_business_transfer_does_not_trigger_watchdog() {
    let (echo_addr, echo_h) = spawn_echo().await;
    let env = start_env(1, 1, 2, 4, echo_addr.ip()).await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);

    let mut app = socks_connect(env.socks_port, echo_addr)
        .await
        .expect("socks connect");
    for i in 0..30u8 {
        let payload = [i; 16];
        timeout(Duration::from_secs(2), async {
            app.write_all(&payload).await.unwrap();
            app.flush().await.unwrap();
            let mut got = [0u8; 16];
            app.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload);
        })
        .await
        .expect("business transfer timed out");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(env.cli_metrics.state(), SessionState::Ready);
    assert_eq!(env.cli_metrics.generation(), 1);
    assert_eq!(env.cli_metrics.active_streams(), 1);
    drop(app);
    assert!(
        wait_until(
            || env.cli_metrics.active_streams() == 0,
            Duration::from_secs(2)
        )
        .await,
        "active_streams did not return to zero"
    );
    let json = env.cli_metrics.to_status_json();
    assert!(json.contains("\"reconnect_attempts\":1"));
    assert!(json.contains("\"reconnect_successes\":1"));
    shutdown_env(env).await;
    echo_h.abort();
}

/// b2. 业务流持续有大流量也不能给已停滞/缺席的控制流续命。
#[tokio::test]
async fn business_traffic_cannot_extend_dead_control_watchdog() {
    let (echo_addr, echo_h) = spawn_echo().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(128));
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let (ended_tx, ended_rx) = oneshot::channel::<()>();

    let fake_handle = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let transport = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let session = FakeSession::spawn(tcp, transport, 5);
        let mut stream = session.open_stream().await.compat();
        stream
            .write_all(&encode_proxy_open(echo_addr))
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let (rep, _) = timeout(Duration::from_secs(2), read_open_reply(&mut stream))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rep, REP_SUCCEEDED);
        let _ = started_tx.send(());
        // 不打开控制流、不发任何心跳，只持续业务字节流。
        let mut i = 0u8;
        loop {
            i = i.wrapping_add(1);
            let payload = [i; 32];
            if stream.write_all(&payload).await.is_err() || stream.flush().await.is_err() {
                break;
            }
            let mut got = [0u8; 32];
            if stream.read_exact(&mut got).await.is_err() {
                break;
            }
            if got != payload {
                break;
            }
        }
        let _ = ended_tx.send(());
        drop(session);
    });

    let cli_metrics = Metrics::new();
    let cfg = client_cfg(proxy_port, echo_addr.ip(), 1, 1, 2, 4);
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_handle = tokio::spawn(run_client(
        cfg,
        test_psk(),
        cli_metrics.clone(),
        led,
        cli_sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    let ready_at = tokio::time::Instant::now();
    timeout(Duration::from_secs(2), started_rx)
        .await
        .expect("business stream did not start")
        .unwrap();

    timeout(Duration::from_secs(5), ended_rx)
        .await
        .expect("business relay was not cancelled by control watchdog")
        .unwrap();
    let elapsed = ready_at.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1),
        "session died too early: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(4),
        "business traffic extended dead control watchdog: {elapsed:?}"
    );
    assert!(
        wait_until(
            || cli_metrics.state() != SessionState::Ready,
            Duration::from_secs(1)
        )
        .await
    );
    assert_eq!(cli_metrics.active_streams(), 0);
    assert_eq!(cli_metrics.generation(), 1);

    let _ = shutdown_task(cli_sd_tx, cli_handle).await;
    fake_handle.abort();
    echo_h.abort();
}

/// c. 静默黑洞：对端保持 TCP 打开但永不发 PONG/数据，client 有界时间判死并重连。
#[tokio::test]
async fn silent_blackhole_triggers_bounded_watchdog_and_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let server_handle = spawn_blackhole_server(listener);
    let cli_metrics = Metrics::new();
    let cfg = client_cfg(proxy_port, IpAddr::V4(Ipv4Addr::LOCALHOST), 1, 1, 2, 4);
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_handle = tokio::spawn(run_client(
        cfg,
        test_psk(),
        cli_metrics.clone(),
        led,
        cli_sd_rx,
    ));

    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    let first_ready = tokio::time::Instant::now();
    assert!(
        wait_ready(&cli_metrics, 2, Duration::from_secs(6)).await,
        "client did not detect blackhole and reconnect"
    );
    let elapsed = first_ready.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500),
        "blackhole session ended unrealistically fast: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(5),
        "blackhole detection/reconnect exceeded bound: {elapsed:?}"
    );
    let json = cli_metrics.to_status_json();
    assert!(json.contains("\"reconnect_successes\":2"));
    assert!(json.contains("\"session_generation\":2"));

    let _ = shutdown_task(cli_sd_tx, cli_handle).await;
    server_handle.abort();
}

/// d. 服务端重启、客户端重启后都能重新建连并传输精确字节。
#[tokio::test]
async fn server_and_client_restart_reconnect_and_transfer_bytes() {
    let (echo_addr, echo_h) = spawn_echo().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let srv_cfg = server_cfg(tunnel_port, socks_port, 1, 1, 3, 4);
    let cli_cfg = client_cfg(tunnel_port, echo_addr.ip(), 1, 1, 3, 4);
    let psk = test_psk();

    let srv_metrics1 = Metrics::new();
    let (srv1_sd_tx, srv1_sd_rx) = watch::channel(false);
    let srv1_h = tokio::spawn(run_server(
        srv_cfg.clone(),
        psk.clone(),
        None,
        srv_metrics1.clone(),
        srv1_sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);

    let cli_metrics = Metrics::new();
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        cli_cfg.clone(),
        psk.clone(),
        cli_metrics.clone(),
        led,
        cli_sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    let p1 = b"before-server-restart";
    assert_eq!(
        socks_echo_roundtrip(socks_port, echo_addr, p1)
            .await
            .unwrap(),
        p1
    );

    // 重启服务端
    let _ = shutdown_task(srv1_sd_tx, srv1_h).await;
    let srv_metrics2 = Metrics::new();
    let (srv2_sd_tx, srv2_sd_rx) = watch::channel(false);
    let srv2_h = tokio::spawn(run_server(
        srv_cfg.clone(),
        psk.clone(),
        None,
        srv_metrics2.clone(),
        srv2_sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);
    assert!(
        wait_ready(&cli_metrics, 2, Duration::from_secs(8)).await,
        "client did not reconnect after server restart"
    );
    let p2 = b"after-server-restart";
    assert_eq!(
        socks_echo_roundtrip(socks_port, echo_addr, p2)
            .await
            .unwrap(),
        p2
    );

    // 重启客户端
    let _ = shutdown_task(cli_sd_tx, cli_h).await;
    let cli_metrics2 = Metrics::new();
    let (cli2_sd_tx, cli2_sd_rx) = watch::channel(false);
    let led2 = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli2_h = tokio::spawn(run_client(
        cli_cfg,
        psk,
        cli_metrics2.clone(),
        led2,
        cli2_sd_rx,
    ));
    assert!(wait_ready(&cli_metrics2, 1, Duration::from_secs(5)).await);
    let p3 = b"after-client-restart";
    assert_eq!(
        socks_echo_roundtrip(socks_port, echo_addr, p3)
            .await
            .unwrap(),
        p3
    );

    let _ = shutdown_task(cli2_sd_tx, cli2_h).await;
    let _ = shutdown_task(srv2_sd_tx, srv2_h).await;
    echo_h.abort();
}

/// e. 快速重叠重连：单会话发布、无状态倒灌、业务名额不泄漏且上限不被突破。
#[tokio::test]
async fn overlapping_reconnects_single_publish_and_no_permit_leak() {
    let (echo_addr, echo_h) = spawn_echo().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let psk = test_psk();
    let srv_metrics = Metrics::new();
    let (srv_sd_tx, srv_sd_rx) = watch::channel(false);
    let srv_h = tokio::spawn(run_server(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 1),
        psk.clone(),
        None,
        srv_metrics.clone(),
        srv_sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);

    let cli_cfg = client_cfg(tunnel_port, echo_addr.ip(), 1, 1, 2, 1);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);

    // 客户端 A
    let metrics_a = Metrics::new();
    let (sd_a_tx, sd_a_rx) = watch::channel(false);
    let a_h = tokio::spawn(run_client(
        cli_cfg.clone(),
        psk.clone(),
        metrics_a.clone(),
        led.clone(),
        sd_a_rx,
    ));
    assert!(wait_ready(&metrics_a, 1, Duration::from_secs(3)).await);
    let mut app_a = socks_connect(socks_port, echo_addr).await.unwrap();
    app_a.write_all(b"hold-a").await.unwrap();
    let mut echo_a = [0u8; 6];
    app_a.read_exact(&mut echo_a).await.unwrap();
    assert_eq!(&echo_a, b"hold-a");
    assert_eq!(srv_metrics.active_streams(), 1);

    // 客户端 B 替换 A（旧会话业务流仍占用名额）
    let metrics_b = Metrics::new();
    let (sd_b_tx, sd_b_rx) = watch::channel(false);
    let b_h = tokio::spawn(run_client(
        cli_cfg.clone(),
        psk.clone(),
        metrics_b.clone(),
        led.clone(),
        sd_b_rx,
    ));
    assert!(wait_ready(&metrics_b, 1, Duration::from_secs(4)).await);
    assert!(wait_until(|| srv_metrics.generation() == 2, Duration::from_secs(2)).await);
    // 旧代业务流应被服务端会话取消关闭
    let mut tmp = [0u8; 8];
    let closed = timeout(Duration::from_secs(2), app_a.read(&mut tmp)).await;
    assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))));
    drop(app_a);
    let _ = shutdown_task(sd_a_tx, a_h).await;
    assert!(
        wait_until(
            || metrics_b.active_streams() == 0 && srv_metrics.active_streams() == 0,
            Duration::from_secs(2)
        )
        .await,
        "old generation stream leaked admission permits"
    );
    // 旧代清理不得把新代状态覆盖为 Disconnected
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(srv_metrics.state(), SessionState::Ready);
    assert_eq!(srv_metrics.generation(), 2);

    // 名额释放后新连接成功；并发第二流必须被拒绝
    let mut app_b = timeout(Duration::from_secs(2), socks_connect(socks_port, echo_addr))
        .await
        .expect("new stream open timeout")
        .expect("new stream rejected after old gen cleanup");
    app_b.write_all(b"one-byte").await.unwrap();
    let mut got = [0u8; 8];
    app_b.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"one-byte");
    assert_eq!(srv_metrics.active_streams(), 1);
    let second = timeout(Duration::from_secs(2), socks_connect(socks_port, echo_addr)).await;
    assert!(
        matches!(second, Ok(Err(_))),
        "second business stream should be rejected by max_business_streams=1"
    );
    drop(app_b);
    assert!(
        wait_until(
            || srv_metrics.active_streams() == 0 && metrics_b.active_streams() == 0,
            Duration::from_secs(2)
        )
        .await
    );

    // 客户端 C 立即替换 B，验证连续重叠重连仍无状态倒灌/名额泄漏
    let metrics_c = Metrics::new();
    let (sd_c_tx, sd_c_rx) = watch::channel(false);
    let c_h = tokio::spawn(run_client(cli_cfg, psk, metrics_c.clone(), led, sd_c_rx));
    assert!(wait_ready(&metrics_c, 1, Duration::from_secs(4)).await);
    assert!(wait_until(|| srv_metrics.generation() == 3, Duration::from_secs(2)).await);
    let _ = shutdown_task(sd_b_tx, b_h).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(srv_metrics.state(), SessionState::Ready);
    assert_eq!(srv_metrics.generation(), 3);
    assert_eq!(srv_metrics.active_streams(), 0);
    let p = b"after-third-generation";
    assert_eq!(
        socks_echo_roundtrip(socks_port, echo_addr, p)
            .await
            .unwrap(),
        p
    );
    assert!(wait_until(|| srv_metrics.active_streams() == 0, Duration::from_secs(2)).await);

    let _ = shutdown_task(sd_c_tx, c_h).await;
    let _ = shutdown_task(srv_sd_tx, srv_h).await;
    echo_h.abort();
}

/// f. 黑洞之后新连接（SOCKS5 业务流）成功建连并字节精确传输。
#[tokio::test]
async fn blackhole_recovery_new_socks_stream_transfers_exact_bytes() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("debug")
        .with_test_writer()
        .try_init();
    let (echo_addr, echo_h) = spawn_echo().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let psk = test_psk();
    let srv_metrics = Metrics::new();
    let (srv_sd_tx, srv_sd_rx) = watch::channel(false);
    let srv_h = tokio::spawn(run_server(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 4),
        psk.clone(),
        None,
        srv_metrics.clone(),
        srv_sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);

    let (proxy_addr, bh_tx, proxy_h) = spawn_blackhole_proxy(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        tunnel_port,
    ))
    .await;
    let cli_metrics = Metrics::new();
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        client_cfg(proxy_addr.port(), echo_addr.ip(), 1, 1, 2, 4),
        psk,
        cli_metrics.clone(),
        led,
        cli_sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    let before = b"before-blackhole";
    assert_eq!(
        socks_echo_roundtrip(socks_port, echo_addr, before)
            .await
            .unwrap(),
        before
    );

    bh_tx.send(true).unwrap();
    let blackhole_at = tokio::time::Instant::now();
    assert!(
        wait_until(
            || cli_metrics.state() != SessionState::Ready,
            Duration::from_secs(5)
        )
        .await,
        "client did not detect proxied blackhole"
    );
    let detect = blackhole_at.elapsed();
    assert!(
        detect <= Duration::from_secs(4),
        "blackhole detection too slow: {detect:?}"
    );
    bh_tx.send(false).unwrap();
    if !wait_ready(&cli_metrics, 2, Duration::from_secs(6)).await {
        eprintln!(
            "FAIL state={:?} gen={} json={}",
            cli_metrics.state(),
            cli_metrics.generation(),
            cli_metrics.to_status_json()
        );
        panic!("client did not reconnect after blackhole cleared");
    }
    let after = b"after-blackhole-exact-bytes!";
    assert_eq!(
        socks_echo_roundtrip(socks_port, echo_addr, after)
            .await
            .unwrap(),
        after
    );
    let json = cli_metrics.to_status_json();
    assert!(json.contains("\"reconnect_successes\":2"));
    assert!(json.contains("\"session_generation\":2"));
    assert!(
        wait_until(
            || cli_metrics.active_streams() == 0 && srv_metrics.active_streams() == 0,
            Duration::from_secs(2)
        )
        .await,
        "active_streams did not return to zero after blackhole recovery transfer"
    );

    let _ = shutdown_task(cli_sd_tx, cli_h).await;
    let _ = shutdown_task(srv_sd_tx, srv_h).await;
    proxy_h.abort();
    echo_h.abort();
}

/// g. 业务流初始头停滞：期限内关流并释放名额，随后新业务流可正常传输。
#[tokio::test]
async fn stalled_initial_header_times_out_and_releases_permit() {
    let (echo_addr, echo_h) = spawn_echo().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(128));

    let fake_handle = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let transport = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let session = FakeSession::spawn(tcp, transport, 2);
        // 控制流保持健康，避免看门狗干扰初始头期限测试。
        let ctrl = session.open_stream().await;
        let _ctrl_h = spawn_fake_control(ctrl);

        // 只发送流类型，不发送 LEN/目标地址，模拟业务流初始头停滞。
        let mut stalled = session.open_stream().await.compat();
        stalled.write_all(&[MSG_STREAM_KIND_PROXY]).await.unwrap();
        stalled.flush().await.unwrap();
        let stalled_at = tokio::time::Instant::now();
        let mut buf = [0u8; 16];
        let closed = timeout(Duration::from_secs(3), stalled.read(&mut buf))
            .await
            .expect("stalled initial header was not closed within bound");
        assert!(matches!(closed, Ok(0) | Err(_)));
        let elapsed = stalled_at.elapsed();
        assert!(
            elapsed <= Duration::from_millis(2500),
            "stalled header close too slow: {elapsed:?}"
        );
        drop(stalled);

        // 名额已释放：max_business_streams=1 下新流应成功并精确回显。
        let mut stream = session.open_stream().await.compat();
        stream
            .write_all(&encode_proxy_open(echo_addr))
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let (rep, _) = timeout(Duration::from_secs(2), read_open_reply(&mut stream))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rep, REP_SUCCEEDED);
        let payload = b"permit-released-exact";
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), stream.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, payload);
        drop(session);
    });

    let cli_metrics = Metrics::new();
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        client_cfg(proxy_port, echo_addr.ip(), 1, 1, 1, 1),
        test_psk(),
        cli_metrics,
        led,
        cli_sd_rx,
    ));
    timeout(Duration::from_secs(8), fake_handle)
        .await
        .expect("fake server scenario timeout")
        .expect("fake server scenario panic");
    let _ = shutdown_task(cli_sd_tx, cli_h).await;
    echo_h.abort();
}

/// 控制流关闭（TCP 仍保持打开）必须在远短于看门狗期限的时间内触发清理与重连。
#[tokio::test]
async fn control_stream_close_triggers_bounded_reconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(128));
    let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
    let mut dropped_opt = Some(dropped_tx);

    let fake_handle = tokio::spawn(async move {
        let mut conn_idx = 0u32;
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            conn_idx += 1;
            let psk = psk.clone();
            let cache = cache.clone();
            let dropped_tx = if conn_idx == 1 {
                dropped_opt.take()
            } else {
                None
            };
            tokio::spawn(async move {
                let Ok(Ok(transport)) = timeout(
                    Duration::from_secs(2),
                    server_handshake(&mut tcp, &psk, &cache),
                )
                .await
                else {
                    return;
                };
                let session = FakeSession::spawn(tcp, transport, 5);
                if let Some(tx) = dropped_tx {
                    let Ok(ctrl) = timeout(Duration::from_secs(2), session.open_stream()).await
                    else {
                        return;
                    };
                    let mut ctrl = ctrl.compat();
                    if ctrl.write_all(&[MSG_STREAM_KIND_CONTROL]).await.is_err()
                        || ctrl.flush().await.is_err()
                    {
                        return;
                    }
                    // 立即关闭控制流，但保持底层 TCP/yamux 会话打开。
                    drop(ctrl);
                    let _ = tx.send(());
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    drop(session);
                } else {
                    let ctrl = match timeout(Duration::from_secs(2), session.open_stream()).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let ctrl_task = spawn_fake_control(ctrl);
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    ctrl_task.abort();
                    drop(session);
                }
            });
        }
    });

    let cli_metrics = Metrics::new();
    let (cli_sd_tx, cli_sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    // 存活窗口 = 5 + 5 = 10s；控制流关闭应在约一次退避内触发重连，而非等待 10s。
    let cli_h = tokio::spawn(run_client(
        client_cfg(proxy_port, IpAddr::V4(Ipv4Addr::LOCALHOST), 5, 5, 2, 4),
        test_psk(),
        cli_metrics.clone(),
        led,
        cli_sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    timeout(Duration::from_secs(3), dropped_rx)
        .await
        .expect("first control stream was not established")
        .unwrap();
    let closed_at = tokio::time::Instant::now();
    assert!(
        wait_ready(&cli_metrics, 2, Duration::from_secs(5)).await,
        "client did not reconnect after control stream close"
    );
    let elapsed = closed_at.elapsed();
    assert!(
        elapsed <= Duration::from_secs(5),
        "control stream close detection took too long: {elapsed:?}"
    );
    let json = cli_metrics.to_status_json();
    assert!(json.contains("\"session_generation\":2"));
    assert!(json.contains("\"reconnect_successes\":2"));
    assert_eq!(cli_metrics.active_streams(), 0);

    let _ = shutdown_task(cli_sd_tx, cli_h).await;
    fake_handle.abort();
}

/// shutdown 必须在有界时间内打断半开握手等待与重连退避。
#[tokio::test]
async fn shutdown_interrupts_silent_handshake_and_backoff() {
    // 阶段 1：对端接受 TCP 但永不完成 Noise 握手，handshake_timeout=5s。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hold_handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 64];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });

    let metrics = Metrics::new();
    let (sd_tx, sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let handle = tokio::spawn(run_client(
        client_cfg(port, IpAddr::V4(Ipv4Addr::LOCALHOST), 1, 1, 5, 4),
        test_psk(),
        metrics.clone(),
        led.clone(),
        sd_rx,
    ));
    assert!(
        wait_until(
            || metrics.state() == SessionState::Authenticating,
            Duration::from_secs(2)
        )
        .await,
        "client did not enter authenticating state"
    );
    let hs_shutdown_at = tokio::time::Instant::now();
    let _ = sd_tx.send(true);
    timeout(Duration::from_millis(800), handle)
        .await
        .expect("shutdown did not interrupt silent handshake")
        .expect("client task panicked")
        .expect("client task io error");
    assert!(hs_shutdown_at.elapsed() < Duration::from_secs(1));
    hold_handle.abort();

    // 阶段 2：连接被拒绝后进入退避等待（首个退避 0.8s..=1.2s），shutdown 立即打断。
    let dead_port = free_port().await;
    let metrics2 = Metrics::new();
    let (sd2_tx, sd2_rx) = watch::channel(false);
    let handle2 = tokio::spawn(run_client(
        client_cfg(dead_port, IpAddr::V4(Ipv4Addr::LOCALHOST), 1, 1, 5, 4),
        test_psk(),
        metrics2.clone(),
        led,
        sd2_rx,
    ));
    assert!(
        wait_until(
            || metrics2.state() == SessionState::Disconnected
                && metrics2
                    .to_status_json()
                    .contains("\"reconnect_attempts\":1"),
            Duration::from_secs(2)
        )
        .await,
        "client did not enter reconnect backoff"
    );
    let backoff_shutdown_at = tokio::time::Instant::now();
    let _ = sd2_tx.send(true);
    timeout(Duration::from_millis(700), handle2)
        .await
        .expect("shutdown did not interrupt reconnect backoff")
        .expect("client task panicked")
        .expect("client task io error");
    assert!(backoff_shutdown_at.elapsed() < Duration::from_millis(700));
}
