use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use snow::Builder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config as YamuxConfig, Connection, Mode, Stream as YamuxStream};
use zeroize::Zeroizing;

use homerelay::config::{parse_psk_hex, ClientConfig, ServerConfig};
use homerelay::crypto::{
    client_handshake, server_handshake, CryptoError, NoiseTransport, ReplayCache, NOISE_PATTERN,
};
use homerelay::heartbeat::{read_ctrl_msg, read_ctrl_msg_timeout, write_ctrl_msg};
use homerelay::io_adapter::NoiseFramedStream;
use homerelay::led::LedController;
use homerelay::metrics::{Metrics, SessionState};
use homerelay::policy::{is_public_global_ip, OutboundPolicy, PolicyError};
use homerelay::protocol::{
    decode_ready, encode_ready_ack, read_frame, write_frame, FrameType, OpenTarget, TargetAddr,
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, FRAME_HEADER_LEN, MAX_CIPHERTEXT_RECORD_LEN,
    MAX_HANDSHAKE_FRAME_LEN, MSG_CTRL_PING, MSG_CTRL_PONG, MSG_STREAM_KIND_CONTROL,
    MSG_STREAM_KIND_PROXY, PROTOCOL_PROLOGUE, YAMUX_SPLIT_SEND_SIZE,
};
use homerelay::session::{run_client, run_server};
use homerelay::socks5::{
    encode_open_reply, rep_for_policy_error, CMD_BIND, REP_ATYP_NOT_SUPPORTED,
    REP_CMD_NOT_SUPPORTED, REP_CONNECTION_REFUSED, REP_GENERAL_FAILURE, REP_HOST_UNREACHABLE,
    REP_NETWORK_UNREACHABLE, REP_NOT_ALLOWED, REP_SUCCEEDED, REP_TTL_EXPIRED,
};

// 测试专用 PSK 夹具（固定测试值，非生产密钥，仅用于集成测试）。
fn test_psk() -> Zeroizing<[u8; 32]> {
    parse_psk_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("valid test psk")
}

// 测试专用错误 PSK 夹具（非生产密钥）。
fn wrong_psk() -> Zeroizing<[u8; 32]> {
    parse_psk_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        .expect("valid wrong test psk")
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
    max_unauth_conns: usize,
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
        max_unauth_conns,
        status_listen: None,
        log_level: "warn".into(),
    }
}

fn client_cfg(
    server_port: u16,
    allow_private_cidrs: Vec<String>,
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
        allow_private_cidrs,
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
                        if sock.write_all(&buf[..n]).await.is_err() || sock.flush().await.is_err() {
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

/// 在同一端口上同时监听 IPv4/IPv6 回环，便于域名 localhost 解析出多个结果时都能连通。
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

async fn socks_greeting(app: &mut TcpStream) -> io::Result<[u8; 2]> {
    app.write_all(&[0x05, 0x01, 0x00]).await?;
    app.flush().await?;
    let mut r = [0u8; 2];
    app.read_exact(&mut r).await?;
    Ok(r)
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

async fn read_socks5_reply<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(u8, Option<SocketAddr>)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad socks5 reply version",
        ));
    }
    let rep = hdr[1];
    let addr = match hdr[3] {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected reply atyp {other}"),
            ));
        }
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    let bound = if rep == REP_SUCCEEDED {
        Some(SocketAddr::new(addr, port))
    } else {
        None
    };
    Ok((rep, bound))
}

async fn open_socks5(socks_port: u16) -> TcpStream {
    let mut app = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .expect("socks tcp connect");
    let method = socks_greeting(&mut app).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);
    app
}

async fn socks_connect_target(socks_port: u16, target: &TargetAddr, port: u16) -> (TcpStream, u8) {
    let mut app = open_socks5(socks_port).await;
    app.write_all(&encode_socks5_connect(target, port))
        .await
        .unwrap();
    app.flush().await.unwrap();
    let (rep, _) = read_socks5_reply(&mut app).await.unwrap();
    (app, rep)
}

async fn socks_echo_roundtrip(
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
    timeout(Duration::from_secs(2), app.read_exact(&mut got))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "echo read timed out"))??;
    Ok(got)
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

// ---------------------------------------------------------------------------
// Fake yamux server session (used to drive the real client with crafted streams)
// ---------------------------------------------------------------------------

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
        let (open_tx, mut open_rx) = mpsc::channel::<oneshot::Sender<Result<YamuxStream, ()>>>(16);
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
                        Poll::Ready(Some(Ok(stream))) => {
                            drop(stream);
                            return Poll::Ready(FakeDriverEvent::Continue);
                        }
                        Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                            return Poll::Ready(FakeDriverEvent::Closed);
                        }
                        Poll::Pending => {}
                    }
                    if pending.is_some() {
                        match conn.poll_new_outbound(cx) {
                            Poll::Ready(Ok(stream)) => {
                                return Poll::Ready(FakeDriverEvent::Opened(stream));
                            }
                            Poll::Ready(Err(_)) => {
                                return Poll::Ready(FakeDriverEvent::Closed);
                            }
                            Poll::Pending => {}
                        }
                    }
                    Poll::Pending
                });
                tokio::select! {
                    ev = evt => match ev {
                        FakeDriverEvent::Continue => {}
                        FakeDriverEvent::Opened(stream) => {
                            if let Some(tx) = pending.take() {
                                let _ = tx.send(Ok(stream));
                            }
                        }
                        FakeDriverEvent::Closed => break,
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

fn encode_proxy_open(target: &TargetAddr, port: u16) -> Vec<u8> {
    let payload = match target {
        TargetAddr::Ipv4(v4) => {
            let mut p = vec![ATYP_IPV4];
            p.extend_from_slice(&v4.octets());
            p
        }
        TargetAddr::Ipv6(v6) => {
            let mut p = vec![ATYP_IPV6];
            p.extend_from_slice(&v6.octets());
            p
        }
        TargetAddr::Domain(host) => {
            let mut p = vec![ATYP_DOMAIN, host.len() as u8];
            p.extend_from_slice(host.as_bytes());
            p
        }
    };
    let mut with_port = payload;
    with_port.extend_from_slice(&port.to_be_bytes());
    let mut out = vec![MSG_STREAM_KIND_PROXY];
    out.extend_from_slice(&(with_port.len() as u16).to_be_bytes());
    out.extend_from_slice(&with_port);
    out
}

// ---------------------------------------------------------------------------
// Raw Noise client helpers (for auth / replay / malformed frame tests)
// ---------------------------------------------------------------------------

fn compute_test_ready_tag(handshake_hash: &[u8], nonce: &[u8; 16]) -> [u8; 16] {
    let mut tag = [0u8; 16];
    for i in 0..16 {
        let h1 = handshake_hash.get(i).copied().unwrap_or(0);
        let h2 = handshake_hash.get(i + 16).copied().unwrap_or(0);
        tag[i] = h1 ^ h2 ^ nonce[i] ^ 0xA5;
    }
    tag
}

/// 手工执行 NNpsk0 握手与 READY/ACK，返回捕获的客户端握手 msg1 字节。
async fn raw_noise_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    psk: &[u8; 32],
    ack_mode: RawAckMode,
) -> Result<Vec<u8>, String> {
    let params = NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| e.to_string())?;
    let mut hs = Builder::new(params)
        .psk(0, psk)
        .map_err(|e| e.to_string())?
        .prologue(PROTOCOL_PROLOGUE)
        .map_err(|e| e.to_string())?
        .build_initiator()
        .map_err(|e| e.to_string())?;
    let mut msg_buf = vec![0u8; MAX_HANDSHAKE_FRAME_LEN];
    let len = hs
        .write_message(&[], &mut msg_buf)
        .map_err(|e| e.to_string())?;
    let msg1 = msg_buf[..len].to_vec();
    write_frame(stream, FrameType::Handshake, &msg1)
        .await
        .map_err(|e| e.to_string())?;

    let mut read_buf = Vec::with_capacity(MAX_HANDSHAKE_FRAME_LEN);
    let mut scratch = vec![0u8; MAX_HANDSHAKE_FRAME_LEN];
    read_frame(stream, FrameType::Handshake, &mut read_buf)
        .await
        .map_err(|e| e.to_string())?;
    hs.read_message(&read_buf, &mut scratch)
        .map_err(|e| e.to_string())?;
    let hs_hash = hs.get_handshake_hash().to_vec();
    let mut ts = hs.into_transport_mode().map_err(|e| e.to_string())?;

    read_frame(stream, FrameType::Transport, &mut read_buf)
        .await
        .map_err(|e| e.to_string())?;
    let mut pt = vec![0u8; 1024];
    let pt_len = ts
        .read_message(&read_buf, &mut pt)
        .map_err(|e| e.to_string())?;
    let nonce = decode_ready(&pt[..pt_len]).map_err(|e| e.to_string())?;
    match ack_mode {
        RawAckMode::None => {}
        RawAckMode::Valid => {
            let tag = compute_test_ready_tag(&hs_hash, &nonce);
            let ack = encode_ready_ack(&nonce, &tag);
            let mut ct = vec![0u8; MAX_CIPHERTEXT_RECORD_LEN];
            let n = ts.write_message(&ack, &mut ct).map_err(|e| e.to_string())?;
            write_frame(stream, FrameType::Transport, &ct[..n])
                .await
                .map_err(|e| e.to_string())?;
        }
        RawAckMode::WrongTag => {
            let mut tag = compute_test_ready_tag(&hs_hash, &nonce);
            tag[0] ^= 0xFF;
            let ack = encode_ready_ack(&nonce, &tag);
            let mut ct = vec![0u8; MAX_CIPHERTEXT_RECORD_LEN];
            let n = ts.write_message(&ack, &mut ct).map_err(|e| e.to_string())?;
            write_frame(stream, FrameType::Transport, &ct[..n])
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(msg1)
}

#[derive(Clone, Copy)]
enum RawAckMode {
    None,
    Valid,
    WrongTag,
}

/// 进行一次真实 TCP 上的客户端/服务端 Noise 握手，返回两端原始连接与传输状态。
async fn handshake_tcp_pair() -> (TcpStream, NoiseTransport, TcpStream, NoiseTransport) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let psk = test_psk();
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let cache = ReplayCache::new(64);
        let transport = server_handshake(&mut tcp, &psk, &cache).await.unwrap();
        (tcp, transport)
    });
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let cli_transport = client_handshake(&mut cli, &test_psk()).await.unwrap();
    let (srv_tcp, srv_transport) = server.await.unwrap();
    (cli, cli_transport, srv_tcp, srv_transport)
}

fn assert_public(ip: &str) {
    assert!(
        is_public_global_ip(ip.parse().unwrap()),
        "expected public ip {ip}"
    );
}

fn assert_denied(ip: &str) {
    assert!(
        !is_public_global_ip(ip.parse().unwrap()),
        "expected denied ip {ip}"
    );
}

// ===========================================================================
// Item 1: authentication, READY/ACK publication, replay, healthy session
// ===========================================================================

/// 认证回归：错误 PSK、全零伪造握手消息、缺失握手数据都必须被有界拒绝。
#[tokio::test]
async fn hr03_auth_wrong_missing_and_malformed_psk_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(64));
    let srv = tokio::spawn({
        let psk = psk.clone();
        let cache = cache.clone();
        async move {
            let (mut s, _) = listener.accept().await.unwrap();
            server_handshake(&mut s, &psk, &cache).await.is_err()
        }
    });
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let bad = timeout(
        Duration::from_secs(2),
        client_handshake(&mut cli, &wrong_psk()),
    )
    .await
    .expect("wrong psk handshake hung");
    assert!(bad.is_err());
    assert!(srv.await.unwrap());

    // 伪造全零握手消息（缺失有效临时公钥/PSK 证明）。
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn({
        let psk = psk.clone();
        let cache = cache.clone();
        async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            matches!(
                timeout(
                    Duration::from_secs(2),
                    server_handshake(&mut s, &psk, &cache)
                )
                .await,
                Ok(Err(_))
            )
        }
    });
    let mut raw = TcpStream::connect(addr2).await.unwrap();
    write_frame(&mut raw, FrameType::Handshake, &[0u8; 32])
        .await
        .unwrap();
    assert!(srv2.await.unwrap());

    // 完全缺失握手数据：在对端关闭后必须立即得到错误而不是无限等待。
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let srv3 = tokio::spawn({
        let psk = psk.clone();
        let cache = cache.clone();
        async move {
            let (mut s, _) = listener3.accept().await.unwrap();
            matches!(
                timeout(
                    Duration::from_millis(300),
                    server_handshake(&mut s, &psk, &cache)
                )
                .await,
                Ok(Err(_))
            )
        }
    });
    let raw3 = TcpStream::connect(addr3).await.unwrap();
    drop(raw3);
    assert!(srv3.await.unwrap());
}

/// 重放旧握手 msg1 必须命中 ReplayDetected 并被拒绝。
#[tokio::test]
async fn hr03_auth_replayed_old_handshake_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(64));
    let srv = tokio::spawn({
        let psk = psk.clone();
        let cache = cache.clone();
        async move {
            let (mut s, _) = listener.accept().await.unwrap();
            server_handshake(&mut s, &psk, &cache).await
        }
    });
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let msg1 = raw_noise_handshake(&mut cli, &psk, RawAckMode::Valid)
        .await
        .expect("raw handshake ok");
    assert!(srv.await.unwrap().is_ok());
    drop(cli);

    // 重放捕获的旧 msg1 到同一 ReplayCache。
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn({
        let psk = psk.clone();
        let cache = cache.clone();
        async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            timeout(
                Duration::from_secs(2),
                server_handshake(&mut s, &psk, &cache),
            )
            .await
            .expect("replay handshake hung")
        }
    });
    let mut replay = TcpStream::connect(addr2).await.unwrap();
    write_frame(&mut replay, FrameType::Handshake, &msg1)
        .await
        .unwrap();
    let err = srv2
        .await
        .unwrap()
        .err()
        .expect("replayed handshake must be rejected");
    assert!(matches!(err, CryptoError::ReplayDetected), "err={err}");
}

/// 未完成 READY_ACK 的新连接（只完成 Noise 握手与 READY 挑战）不得顶替健康会话，
/// 错误 ACK 同样被拒绝；期间及之后健康会话仍可精确传输字节。
#[tokio::test]
async fn hr03_session_not_published_before_ready_ack_and_healthy_session_kept() {
    let (echo_addr, echo_h) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 5, 4, 8),
        client_cfg(
            tunnel_port,
            vec![format!("{}/32", echo_addr.ip())],
            1,
            1,
            5,
            4,
        ),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);
    assert!(wait_ready(&env.srv_metrics, 1, Duration::from_secs(3)).await);
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST);
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"before-attacker"
        )
        .await
        .unwrap(),
        b"before-attacker"
    );
    let rejected_before = env
        .srv_metrics
        .to_status_json()
        .split("\"rejected_streams\":")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    // 攻击者 1：完成 Noise 握手并收到 READY，但不发送 READY_ACK，保持连接打开。
    let mut attacker = TcpStream::connect(("127.0.0.1", tunnel_port))
        .await
        .unwrap();
    raw_noise_handshake(&mut attacker, &test_psk(), RawAckMode::None)
        .await
        .expect("attacker reaches READY challenge");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(env.srv_metrics.generation(), 1);
    assert_eq!(env.srv_metrics.state(), SessionState::Ready);
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"during-no-ack-attack"
        )
        .await
        .unwrap(),
        b"during-no-ack-attack"
    );
    drop(attacker);

    // 攻击者 2：发送错误的 READY_ACK 绑定标签，必须被服务端拒绝。
    let mut bad_ack = TcpStream::connect(("127.0.0.1", tunnel_port))
        .await
        .unwrap();
    raw_noise_handshake(&mut bad_ack, &test_psk(), RawAckMode::WrongTag)
        .await
        .expect("attacker reaches READY challenge");
    tokio::time::sleep(Duration::from_millis(250)).await;
    drop(bad_ack);

    assert_eq!(env.srv_metrics.generation(), 1);
    assert_eq!(env.srv_metrics.state(), SessionState::Ready);
    let rejected_after = env
        .srv_metrics
        .to_status_json()
        .split("\"rejected_streams\":")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(rejected_after >= rejected_before + 2);
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"after-attacks-healthy"
        )
        .await
        .unwrap(),
        b"after-attacks-healthy"
    );
    shutdown_env(env).await;
    echo_h.abort();
}

/// 未认证的新连接尝试期间与失败后，健康会话保持 Ready 且业务字节精确。
#[tokio::test]
async fn hr03_unauthenticated_connection_does_not_displace_healthy_session() {
    let (echo_addr, echo_h) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 4, 8),
        client_cfg(
            tunnel_port,
            vec![format!("{}/32", echo_addr.ip())],
            1,
            1,
            2,
            4,
        ),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);
    assert!(wait_ready(&env.srv_metrics, 1, Duration::from_secs(3)).await);
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST);

    // 多种未认证尝试同时存在：半开 TCP、错误 PSK 握手。
    let mut stalled = TcpStream::connect(("127.0.0.1", tunnel_port))
        .await
        .unwrap();
    stalled
        .write_all(&[FrameType::Handshake as u8, 0, 32])
        .await
        .unwrap();
    let wrong_psk = wrong_psk();
    let wrong_task = tokio::spawn(async move {
        let mut attacker = TcpStream::connect(("127.0.0.1", tunnel_port))
            .await
            .unwrap();
        let _ = timeout(
            Duration::from_millis(400),
            client_handshake(&mut attacker, &wrong_psk),
        )
        .await;
        attacker
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"healthy-during-unauth"
        )
        .await
        .unwrap(),
        b"healthy-during-unauth"
    );
    assert_eq!(env.srv_metrics.generation(), 1);
    assert_eq!(env.srv_metrics.state(), SessionState::Ready);

    let _wrong_attacker = wrong_task.await.unwrap();
    drop(stalled);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(env.srv_metrics.generation(), 1);
    assert_eq!(env.srv_metrics.state(), SessionState::Ready);
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"healthy-after-unauth"
        )
        .await
        .unwrap(),
        b"healthy-after-unauth"
    );
    shutdown_env(env).await;
    echo_h.abort();
}

/// 旧代数发布/状态/心跳消息必须被 Metrics 拒绝，不能覆盖新代数。
#[test]
fn hr03_stale_generation_publication_rejected() {
    let m = Metrics::new();
    assert!(m.publish_session(1, SessionState::Ready));
    assert!(m.publish_session(2, SessionState::Ready));
    assert!(!m.publish_session(1, SessionState::Ready));
    assert!(!m.publish_session(2, SessionState::Disconnected));
    assert!(!m.set_state_if_generation(1, SessionState::Disconnected));
    assert!(!m.mark_heartbeat_ok_if_generation(1));
    assert_eq!(m.generation(), 2);
    assert_eq!(m.state(), SessionState::Ready);
}

// ---------------------------------------------------------------------------
// Item 1/2: control frame sequence replay protection (real client + fake server)
// ---------------------------------------------------------------------------

/// 原失败例：重复的旧控制 PING 序号（重放）必须关闭会话并在有界时间重连。
#[tokio::test]
async fn hr03_control_replay_duplicate_ping_seq_closes_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(128));
    let (dup_sent_tx, dup_sent_rx) = oneshot::channel::<()>();

    let fake = tokio::spawn(async move {
        let (mut tcp1, _) = listener.accept().await.unwrap();
        let t1 = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp1, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let sess1 = FakeSession::spawn(tcp1, t1, 4);
        let mut ctrl1 = sess1.open_stream().await.compat();
        ctrl1.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl1.flush().await.unwrap();
        write_ctrl_msg(&mut ctrl1, MSG_CTRL_PING, 1).await.unwrap();
        let (kind, seq) = timeout(Duration::from_secs(1), read_ctrl_msg(&mut ctrl1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((kind, seq), (MSG_CTRL_PONG, 1));
        // 重放同一序号 1（旧控制帧）。
        write_ctrl_msg(&mut ctrl1, MSG_CTRL_PING, 1).await.unwrap();
        let _ = dup_sent_tx.send(());

        let (mut tcp2, _) = timeout(Duration::from_secs(4), listener.accept())
            .await
            .expect("client did not reconnect after duplicate control PING")
            .unwrap();
        let t2 = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp2, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let sess2 = FakeSession::spawn(tcp2, t2, 4);
        let mut ctrl2 = sess2.open_stream().await.compat();
        ctrl2.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl2.flush().await.unwrap();
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        for seq in 1u64..=12 {
            ticker.tick().await;
            if write_ctrl_msg(&mut ctrl2, MSG_CTRL_PING, seq)
                .await
                .is_err()
            {
                break;
            }
            let Ok(Ok((k, s))) =
                timeout(Duration::from_millis(500), read_ctrl_msg(&mut ctrl2)).await
            else {
                break;
            };
            if k != MSG_CTRL_PONG || s != seq {
                break;
            }
        }
        drop(sess1);
        drop(sess2);
    });

    let cli_metrics = Metrics::new();
    let (sd_tx, sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        client_cfg(proxy_port, Vec::new(), 1, 1, 2, 4),
        test_psk(),
        cli_metrics.clone(),
        led,
        sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    timeout(Duration::from_secs(2), dup_sent_rx)
        .await
        .expect("fake server did not send duplicate PING")
        .unwrap();
    let replay_at = tokio::time::Instant::now();
    assert!(
        wait_ready(&cli_metrics, 2, Duration::from_secs(4)).await,
        "client accepted replayed control PING and did not reconnect"
    );
    assert!(
        replay_at.elapsed() <= Duration::from_secs(4),
        "reconnect after control replay exceeded bound: {:?}",
        replay_at.elapsed()
    );
    let _ = shutdown_task(sd_tx, cli_h).await;
    fake.abort();
}

/// 绕过尝试：非预期 PONG 与 PING 序号跳变（旧帧/伪造帧）都必须触发关闭与重连；
/// 后续正常递增心跳的新代会话保持可用。
#[tokio::test]
async fn hr03_control_replay_unexpected_pong_and_seq_jump_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(128));

    let fake = tokio::spawn(async move {
        // 连接 1：发送客户端从不预期的 PONG 控制帧。
        let (mut tcp1, _) = listener.accept().await.unwrap();
        let t1 = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp1, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let sess1 = FakeSession::spawn(tcp1, t1, 4);
        let mut ctrl1 = sess1.open_stream().await.compat();
        ctrl1.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl1.flush().await.unwrap();
        write_ctrl_msg(&mut ctrl1, MSG_CTRL_PONG, 1).await.unwrap();

        // 连接 2：正常 PING 1 后直接跳到 PING 3（序号回退/跳变绕过）。
        let (mut tcp2, _) = timeout(Duration::from_secs(4), listener.accept())
            .await
            .expect("client did not reconnect after unexpected PONG")
            .unwrap();
        let t2 = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp2, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let sess2 = FakeSession::spawn(tcp2, t2, 4);
        let mut ctrl2 = sess2.open_stream().await.compat();
        ctrl2.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl2.flush().await.unwrap();
        write_ctrl_msg(&mut ctrl2, MSG_CTRL_PING, 1).await.unwrap();
        let (k, s) = timeout(Duration::from_secs(1), read_ctrl_msg(&mut ctrl2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((k, s), (MSG_CTRL_PONG, 1));
        write_ctrl_msg(&mut ctrl2, MSG_CTRL_PING, 3).await.unwrap();

        // 连接 3：合法递增心跳保持会话可用，供最终合法对照确认。
        let (mut tcp3, _) = timeout(Duration::from_secs(4), listener.accept())
            .await
            .expect("client did not reconnect after seq jump")
            .unwrap();
        let t3 = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp3, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let sess3 = FakeSession::spawn(tcp3, t3, 4);
        let mut ctrl3 = sess3.open_stream().await.compat();
        ctrl3.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl3.flush().await.unwrap();
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        for seq in 1u64..=16 {
            ticker.tick().await;
            if write_ctrl_msg(&mut ctrl3, MSG_CTRL_PING, seq)
                .await
                .is_err()
            {
                break;
            }
            let Ok(Ok((k, s))) =
                timeout(Duration::from_millis(500), read_ctrl_msg(&mut ctrl3)).await
            else {
                break;
            };
            if k != MSG_CTRL_PONG || s != seq {
                break;
            }
        }
        drop(sess1);
        drop(sess2);
        drop(sess3);
    });

    let cli_metrics = Metrics::new();
    let (sd_tx, sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        client_cfg(proxy_port, Vec::new(), 1, 1, 2, 4),
        test_psk(),
        cli_metrics.clone(),
        led,
        sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    assert!(
        wait_ready(&cli_metrics, 3, Duration::from_secs(6)).await,
        "client did not reject PONG / seq jump bypass and reconnect twice"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(cli_metrics.state(), SessionState::Ready);
    assert_eq!(cli_metrics.generation(), 3);
    let _ = shutdown_task(sd_tx, cli_h).await;
    fake.abort();
}

/// 合法对照：严格递增的控制 PING 序号持续得到同序号 PONG，且会话跨过存活窗口保持 Ready。
#[tokio::test]
async fn hr03_control_legal_sequential_heartbeats_keep_session_ready() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let psk = test_psk();
    let cache = Arc::new(ReplayCache::new(128));
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let fake = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let transport = timeout(
            Duration::from_secs(2),
            server_handshake(&mut tcp, &psk, &cache),
        )
        .await
        .unwrap()
        .unwrap();
        let sess = FakeSession::spawn(tcp, transport, 4);
        let mut ctrl = sess.open_stream().await.compat();
        ctrl.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl.flush().await.unwrap();
        // 存活窗口为 1+1=2s；持续正常心跳 2.4s 必须保持会话存活。
        let mut ticker = tokio::time::interval(Duration::from_millis(300));
        for seq in 1u64..=8 {
            ticker.tick().await;
            write_ctrl_msg(&mut ctrl, MSG_CTRL_PING, seq).await.unwrap();
            let (k, s) = timeout(Duration::from_millis(500), read_ctrl_msg(&mut ctrl))
                .await
                .expect("PONG timeout")
                .expect("PONG read");
            assert_eq!((k, s), (MSG_CTRL_PONG, seq));
        }
        let _ = done_tx.send(());
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(sess);
    });

    let cli_metrics = Metrics::new();
    let (sd_tx, sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        client_cfg(proxy_port, Vec::new(), 1, 1, 2, 4),
        test_psk(),
        cli_metrics.clone(),
        led,
        sd_rx,
    ));
    assert!(wait_ready(&cli_metrics, 1, Duration::from_secs(3)).await);
    timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("legal heartbeat sequence did not complete")
        .unwrap();
    assert_eq!(cli_metrics.state(), SessionState::Ready);
    assert_eq!(cli_metrics.generation(), 1);
    let _ = shutdown_task(sd_tx, cli_h).await;
    fake.abort();
}

// ===========================================================================
// Item 2: Noise framing robustness, partial I/O, cancellation/shutdown
// ===========================================================================

#[derive(Default)]
struct ShortWriter {
    bytes: Vec<u8>,
    max: usize,
}

impl AsyncWrite for ShortWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let max = self.max.max(1);
        let n = src.len().min(max);
        self.bytes.extend_from_slice(&src[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 畸形/截断/超长声明帧必须被有界拒绝且不 panic；长度检查发生在分配前。
#[tokio::test]
async fn hr03_noise_framing_malformed_truncated_and_oversized_rejected_bounded() {
    // 协议层：直接验证 read_frame 在 resize 之前拒绝超长声明。
    let mut over: &[u8] = &[FrameType::Transport as u8, 0xFF, 0xFF];
    let mut buf = Vec::new();
    let err = read_frame(&mut over, FrameType::Transport, &mut buf)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        homerelay::protocol::ProtocolError::FrameTooLarge { len: 65535, .. }
    ));
    assert!(
        buf.is_empty(),
        "oversized frame must not allocate body buffer"
    );

    let mut truncated: &[u8] = &[FrameType::Transport as u8, 0x00];
    let err = read_frame(&mut truncated, FrameType::Transport, &mut buf)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        homerelay::protocol::ProtocolError::UnexpectedEof
    ));

    // 加密流层：多种畸形帧构造。
    let cases: Vec<(Vec<u8>, bool)> = vec![
        // 非法帧类型
        (vec![0x99, 0x00, 0x01, 0xAA], false),
        // 零长度 Transport 帧
        (vec![FrameType::Transport as u8, 0x00, 0x00], false),
        // Transport 阶段收到 Handshake 帧类型
        (vec![FrameType::Handshake as u8, 0x00, 0x10], false),
        // 超长声明长度（65535 > MAX_CIPHERTEXT_RECORD_LEN）
        (vec![FrameType::Transport as u8, 0xFF, 0xFF], false),
        // Close 帧带非零长度
        (vec![FrameType::Close as u8, 0x00, 0x01], false),
        // 截断帧头（只发 1 字节后关闭写端）
        (vec![FrameType::Transport as u8], true),
        // 截断帧体（声明 64 字节密文，只发 5 字节后关闭）
        {
            let mut v = vec![FrameType::Transport as u8, 0x00, 0x40];
            v.extend_from_slice(&[0u8; 5]);
            (v, true)
        },
    ];

    for (raw, close_after) in cases {
        let (mut cli_tcp, _cli_t, srv_tcp, srv_t) = handshake_tcp_pair().await;
        let mut framed = NoiseFramedStream::new(srv_tcp, srv_t);
        cli_tcp.write_all(&raw).await.unwrap();
        cli_tcp.flush().await.unwrap();
        if close_after {
            cli_tcp.shutdown().await.unwrap();
            drop(cli_tcp);
        }
        let read_fut = async {
            let mut out = [0u8; 64];
            framed.read(&mut out).await
        };
        let res = timeout(Duration::from_millis(500), read_fut)
            .await
            .expect("malformed/truncated frame hung");
        assert!(res.is_err(), "malformed frame must be rejected");
    }
}

/// 部分写/部分读必须不丢字节、不错位：极小缓冲下 32 KiB 双向精确传输。
#[tokio::test]
async fn hr03_noise_framing_partial_read_write_preserves_bytes() {
    // 协议层 write_frame 在每次仅接受 2 字节的 writer 上仍写出完整帧。
    let mut short = ShortWriter {
        bytes: Vec::new(),
        max: 2,
    };
    let payload: Vec<u8> = (0..200u8).collect();
    write_frame(&mut short, FrameType::Handshake, &payload)
        .await
        .unwrap();
    let mut reader: &[u8] = &short.bytes;
    let mut got = Vec::new();
    let ft = read_frame(&mut reader, FrameType::Handshake, &mut got)
        .await
        .unwrap();
    assert_eq!(ft, FrameType::Handshake);
    assert_eq!(got, payload);

    // Noise 流层：极小 duplex 容量强制底层短写/短读与 Pending 恢复。
    let (_cli_tcp, cli_t, _srv_tcp, srv_t) = handshake_tcp_pair().await;
    let (d_cli, d_srv) = tokio::io::duplex(4);
    let mut cli_framed = NoiseFramedStream::new(d_cli, cli_t);
    let mut srv_framed = NoiseFramedStream::new(d_srv, srv_t);
    let up: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
    let down: Vec<u8> = (0..32 * 1024).map(|i| ((i * 7) % 253) as u8).collect();
    let up_for_write = up.clone();
    let down_for_write = down.clone();

    let cli_task = tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(&mut cli_framed);
        tokio::join!(
            async move {
                w.write_all(&up_for_write).await.unwrap();
                w.flush().await.unwrap();
            },
            async move {
                let mut got = vec![0u8; down_for_write.len()];
                r.read_exact(&mut got).await.unwrap();
                assert_eq!(got, down_for_write);
            }
        );
    });
    let srv_task = tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(&mut srv_framed);
        tokio::join!(
            async move {
                w.write_all(&down).await.unwrap();
                w.flush().await.unwrap();
            },
            async move {
                let mut got = vec![0u8; up.len()];
                r.read_exact(&mut got).await.unwrap();
                assert_eq!(got, up);
            }
        );
    });
    timeout(Duration::from_secs(5), async {
        cli_task.await.unwrap();
        srv_task.await.unwrap();
    })
    .await
    .expect("partial read/write transfer timed out");
}

/// 取消：阻塞中的帧读被 timeout/abort 打断后状态一致，剩余字节到达可继续解密；无任务泄漏。
#[tokio::test]
async fn hr03_noise_framing_cancellation_interrupts_blocked_read_without_leak() {
    let (_cli_tcp, mut cli_t, _srv_tcp, srv_t) = handshake_tcp_pair().await;
    let (mut raw_cli, d_srv) = tokio::io::duplex(1024);
    let mut srv_framed = NoiseFramedStream::new(d_srv, srv_t);

    let plaintext = b"cancel-safe-frame";
    let mut ct = vec![0u8; MAX_CIPHERTEXT_RECORD_LEN];
    let ct_len = cli_t.encrypt_record(plaintext, &mut ct).unwrap();
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + ct_len);
    frame.push(FrameType::Transport as u8);
    frame.extend_from_slice(&(ct_len as u16).to_be_bytes());
    frame.extend_from_slice(&ct[..ct_len]);
    // 只发送帧头 + 部分密文，令读取阻塞在帧体中间。
    let split = FRAME_HEADER_LEN + 5;
    raw_cli.write_all(&frame[..split]).await.unwrap();

    let cancelled = timeout(Duration::from_millis(50), async {
        let mut buf = [0u8; 64];
        srv_framed.read(&mut buf).await
    })
    .await;
    assert!(
        cancelled.is_err(),
        "blocked partial frame read must time out"
    );

    // 取消后补发剩余字节，读取器必须保持已消费的帧头/部分帧体状态。
    raw_cli.write_all(&frame[split..]).await.unwrap();
    let mut out = [0u8; 64];
    let n = timeout(Duration::from_millis(500), srv_framed.read(&mut out))
        .await
        .expect("resume read timed out")
        .expect("resume read failed");
    assert_eq!(&out[..n], plaintext);

    // 取消一个阻塞在空流上的读取任务：abort 后立即结束，不留下后台任务。
    let (idle_cli, idle_srv) = tokio::io::duplex(16);
    let (_c, t2, _s, _st) = handshake_tcp_pair().await;
    let mut idle_framed = NoiseFramedStream::new(idle_srv, t2);
    let read_task = tokio::spawn(async move {
        let mut b = [0u8; 8];
        let _ = idle_framed.read(&mut b).await;
        idle_framed
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    read_task.abort();
    let joined = timeout(Duration::from_millis(500), read_task)
        .await
        .expect("aborted read task did not terminate");
    assert!(joined.is_err(), "read task should be cancelled");
    drop(idle_cli);
}

/// 原失败例（shutdown 修复）：半开握手正在阻塞读帧时，服务端 shutdown 必须立即关闭连接并退出。
#[tokio::test]
async fn hr03_shutdown_interrupts_blocked_half_open_tunnel_handshake() {
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let srv_metrics = Metrics::new();
    let (sd_tx, sd_rx) = watch::channel(false);
    let srv_h = tokio::spawn(run_server(
        server_cfg(tunnel_port, socks_port, 1, 1, 5, 4, 4),
        test_psk(),
        None,
        srv_metrics,
        sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);

    let mut attacker = TcpStream::connect(("127.0.0.1", tunnel_port))
        .await
        .unwrap();
    // 只发送 1 字节帧头（声明长度尚未到达），模拟慢速滴漏/半开握手。
    attacker
        .write_all(&[FrameType::Handshake as u8])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let at = tokio::time::Instant::now();
    let _ = sd_tx.send(true);
    timeout(Duration::from_millis(800), srv_h)
        .await
        .expect("server shutdown did not return promptly")
        .expect("server task panicked")
        .expect("server io error");
    assert!(
        at.elapsed() <= Duration::from_millis(800),
        "shutdown took too long: {:?}",
        at.elapsed()
    );

    // 服务端返回后，半开连接必须已被关闭（读端得到 EOF/错误），不得继续存活到 handshake_timeout。
    let mut buf = [0u8; 1];
    let closed = timeout(Duration::from_millis(500), attacker.read(&mut buf))
        .await
        .expect("half-open connection stayed alive after shutdown");
    assert!(matches!(closed, Ok(0) | Err(_)));
}

/// 绕过构造：多个半开隧道连接 + 一个停滞 SOCKS5 协商同时存在时，shutdown 仍及时打断全部并退出。
#[tokio::test]
async fn hr03_shutdown_interrupts_many_stalled_tasks_and_socks_negotiation() {
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let (sd_tx, sd_rx) = watch::channel(false);
    let mut cfg = server_cfg(tunnel_port, socks_port, 1, 1, 5, 4, 4);
    cfg.socks5_timeout_secs = 5;
    let srv_h = tokio::spawn(run_server(cfg, test_psk(), None, Metrics::new(), sd_rx));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);

    let mut attackers = Vec::new();
    for _ in 0..4 {
        let mut s = TcpStream::connect(("127.0.0.1", tunnel_port))
            .await
            .unwrap();
        s.write_all(&[FrameType::Handshake as u8, 0x00])
            .await
            .unwrap();
        attackers.push(s);
    }
    let mut socks_stalled = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    socks_stalled.write_all(&[0x05, 0x01]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let at = tokio::time::Instant::now();
    let _ = sd_tx.send(true);
    timeout(Duration::from_millis(900), srv_h)
        .await
        .expect("server shutdown did not return promptly")
        .expect("server task panicked")
        .expect("server io error");
    assert!(at.elapsed() <= Duration::from_millis(900));

    let mut buf = [0u8; 1];
    let socks_closed = timeout(Duration::from_millis(500), socks_stalled.read(&mut buf))
        .await
        .expect("stalled SOCKS negotiation stayed alive after shutdown");
    assert!(matches!(socks_closed, Ok(0) | Err(_)));
    for mut s in attackers {
        let r = timeout(Duration::from_millis(500), s.read(&mut buf))
            .await
            .expect("stalled tunnel handshake stayed alive after shutdown");
        assert!(matches!(r, Ok(0) | Err(_)));
    }
}

/// 合法对照：正常健康会话下 shutdown 及时清理并返回。
#[tokio::test]
async fn hr03_normal_shutdown_with_healthy_session_is_prompt() {
    let (echo_addr, echo_h) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 4, 4),
        client_cfg(
            tunnel_port,
            vec![format!("{}/32", echo_addr.ip())],
            1,
            1,
            2,
            4,
        ),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST);
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"normal-shutdown"
        )
        .await
        .unwrap(),
        b"normal-shutdown"
    );
    let at = tokio::time::Instant::now();
    shutdown_env(env).await;
    assert!(
        at.elapsed() <= Duration::from_secs(2),
        "normal shutdown too slow: {:?}",
        at.elapsed()
    );
    echo_h.abort();
}

// ===========================================================================
// Item 3: SOCKS5 address types, reply codes, initial payload, failure replay
// ===========================================================================

/// 合法对照：IPv4 / IPv6 / 域名三类地址均成功，且握手请求粘包携带的初始 payload 不丢失。
#[tokio::test]
async fn hr03_socks5_all_address_types_and_coalesced_payload() {
    let (echo4, echo6, echo_h) = spawn_dual_echo_same_port().await;
    assert_eq!(echo4.port(), echo6.port());
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 8, 8),
        client_cfg(
            tunnel_port,
            vec!["127.0.0.1/32".into(), "::1/128".into()],
            1,
            1,
            2,
            8,
        ),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);

    let t4 = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST);
    assert_eq!(
        socks_echo_roundtrip(env.socks_port, &t4, echo4.port(), b"ipv4-path-exact")
            .await
            .unwrap(),
        b"ipv4-path-exact"
    );
    let t6 = TargetAddr::Ipv6(Ipv6Addr::LOCALHOST);
    assert_eq!(
        socks_echo_roundtrip(env.socks_port, &t6, echo6.port(), b"ipv6-path-exact")
            .await
            .unwrap(),
        b"ipv6-path-exact"
    );
    // 域名在家庭端解析（localhost 可能返回 ::1 与 127.0.0.1 两个结果）。
    let td = TargetAddr::Domain("localhost".into());
    assert_eq!(
        socks_echo_roundtrip(env.socks_port, &td, echo4.port(), b"domain-path-exact")
            .await
            .unwrap(),
        b"domain-path-exact"
    );

    // 将 SOCKS5 协商、CONNECT 请求与初始 payload 一次性粘包写入同一 TCP 流。
    let mut app = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    let payload = b"coalesced-initial-payload-must-survive";
    // 完整请求为 greeting(3) + CONNECT(10)，随后紧跟初始 payload。
    let mut full = vec![0x05, 0x01, 0x00];
    full.extend_from_slice(&encode_socks5_connect(&t4, echo4.port()));
    full.extend_from_slice(payload);
    app.write_all(&full).await.unwrap();
    app.flush().await.unwrap();
    let mut method = [0u8; 2];
    app.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);
    let (rep, _) = read_socks5_reply(&mut app).await.unwrap();
    assert_eq!(rep, REP_SUCCEEDED);
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(2), app.read_exact(&mut got))
        .await
        .expect("coalesced payload read timed out")
        .unwrap();
    assert_eq!(&got, payload);

    shutdown_env(env).await;
    echo_h.abort();
}

/// 原失败例（回复码修复）：非法 UTF-8 域名必须以错误回复码拒绝而不是静默断开；
/// 空域名、未知 ATYP、不支持命令返回各自一致的失败回复码。
#[tokio::test]
async fn hr03_socks5_malformed_requests_return_consistent_error_reply_codes() {
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 4, 4),
        client_cfg(tunnel_port, Vec::new(), 1, 1, 2, 4),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);

    // 非法 UTF-8 域名：05 01 00 03 02 FF FE 00 50
    let mut app = open_socks5(socks_port).await;
    app.write_all(&[0x05, 0x01, 0x00, 0x03, 0x02, 0xFF, 0xFE, 0x00, 0x50])
        .await
        .unwrap();
    app.flush().await.unwrap();
    let (rep, _) = timeout(Duration::from_millis(800), read_socks5_reply(&mut app))
        .await
        .expect("invalid UTF-8 domain got no reply")
        .unwrap();
    assert_eq!(rep, REP_GENERAL_FAILURE);

    // 空域名：长度 0 -> 通用失败。
    let mut app = open_socks5(socks_port).await;
    app.write_all(&[0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50])
        .await
        .unwrap();
    app.flush().await.unwrap();
    let (rep, _) = timeout(Duration::from_millis(800), read_socks5_reply(&mut app))
        .await
        .expect("empty domain got no reply")
        .unwrap();
    assert_eq!(rep, REP_GENERAL_FAILURE);

    // 未知 ATYP 0x09 -> REP_ATYP_NOT_SUPPORTED (0x08)。
    let mut app = open_socks5(socks_port).await;
    app.write_all(&[0x05, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50])
        .await
        .unwrap();
    app.flush().await.unwrap();
    let (rep, _) = timeout(Duration::from_millis(800), read_socks5_reply(&mut app))
        .await
        .expect("unknown atyp got no reply")
        .unwrap();
    assert_eq!(rep, REP_ATYP_NOT_SUPPORTED);

    // 不支持命令 BIND -> REP_CMD_NOT_SUPPORTED (0x07)。
    let mut app = open_socks5(socks_port).await;
    app.write_all(&[0x05, CMD_BIND, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0x00, 0x50])
        .await
        .unwrap();
    app.flush().await.unwrap();
    let (rep, _) = timeout(Duration::from_millis(800), read_socks5_reply(&mut app))
        .await
        .expect("unsupported cmd got no reply")
        .unwrap();
    assert_eq!(rep, REP_CMD_NOT_SUPPORTED);

    shutdown_env(env).await;
}

/// 回复码映射：拒绝/不可达/超时/通用失败分别映射到一致且不同的 SOCKS5 回复码。
#[test]
fn hr03_socks5_policy_error_reply_mapping_is_consistent() {
    assert_eq!(
        rep_for_policy_error(&PolicyError::Denied("test".into())),
        REP_NOT_ALLOWED
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::ConnectFailed("refused".into())),
        REP_CONNECTION_REFUSED
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::NetworkUnreachable("net".into())),
        REP_NETWORK_UNREACHABLE
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::HostUnreachable("host".into())),
        REP_HOST_UNREACHABLE
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::DnsFailed("dns".into())),
        REP_HOST_UNREACHABLE
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::DnsBusy),
        REP_HOST_UNREACHABLE
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::ConnectTimeout),
        REP_TTL_EXPIRED
    );
    assert_eq!(
        rep_for_policy_error(&PolicyError::ConnectGeneral("other".into())),
        REP_GENERAL_FAILURE
    );
}

/// 绕过尝试：家庭端连接失败/策略拒绝时必须返回失败回复码而不是先报成功再断开。
#[tokio::test]
async fn hr03_socks5_home_connect_failure_reports_error_not_success() {
    let echo_port = free_port().await; // 未监听端口 -> 家庭端 ConnectionRefused
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 2, 4, 4),
        client_cfg(tunnel_port, vec!["127.0.0.1/32".into()], 1, 1, 2, 4),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);

    // 1) 家庭端拒绝连接：必须收到 REP_CONNECTION_REFUSED 并随后关闭，且绝不是先成功。
    let t4 = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST);
    let (mut app, rep) = socks_connect_target(env.socks_port, &t4, echo_port).await;
    assert_eq!(rep, REP_CONNECTION_REFUSED);
    let mut buf = [0u8; 1];
    let closed = timeout(Duration::from_millis(800), app.read(&mut buf))
        .await
        .expect("failed connection did not close");
    assert!(matches!(closed, Ok(0) | Err(_)));

    // 2) 私网目的受策略限制：返回 REP_NOT_ALLOWED (0x02)。
    let private = TargetAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
    let (_app, rep) = socks_connect_target(env.socks_port, &private, 80).await;
    assert_eq!(rep, REP_NOT_ALLOWED);

    // 3) IPv4-mapped IPv6 指向私网同样不得绕过策略。
    let mapped_private: Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
    let mapped = TargetAddr::Ipv6(mapped_private);
    let (_app, rep) = socks_connect_target(env.socks_port, &mapped, 80).await;
    assert_eq!(rep, REP_NOT_ALLOWED);

    // 4) 不可达/无健康会话场景：无客户端时 host unreachable，不直连。
    shutdown_env(env).await;
}

// ===========================================================================
// Item 4: DNS home-side resolution, private policy, IPv4-mapped, TOCTOU
// ===========================================================================

/// 原失败例（策略补强）：保留/过渡地址与 IPv4-mapped 私网地址必须全部拒绝。
#[test]
fn hr03_policy_denies_private_reserved_transition_and_mapped_addresses() {
    // IPv4 私网/保留/特殊用途
    for ip in [
        "0.0.0.0",
        "10.0.0.1",
        "10.255.255.255",
        "100.64.0.1",
        "100.100.100.200",
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.0.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert_denied(ip);
    }
    // IPv6 回环/未指定/组播/ULA/链路本地/站点本地/文档/Teredo/6to4/NAT64/兼容地址
    for ip in [
        "::",
        "::1",
        "ff02::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "febf::1",
        "fec0::1",
        "2001:db8::1",
        "2001::1",
        "2001:2::1",
        "2002:7f00:1::1",
        "64:ff9b::7f00:1",
        "::7f00:1",
        "3fff::1",
    ] {
        assert_denied(ip);
    }
    // IPv4-mapped IPv6 不得绕过 IPv4 策略（回环/RFC1918/链路本地/CGNAT/未指定）
    for ip in [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:172.16.5.4",
        "::ffff:192.168.1.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::ffff:0.0.0.0",
    ] {
        assert_denied(ip);
    }
    // 合法公网对照
    assert_public("1.1.1.1");
    assert_public("8.8.8.8");
    assert_public("223.5.5.5");
    assert_public("2606:4700:4700::1111");
    assert_public("2001:4860:4860::8888");
}

/// 绕过尝试：混合解析结果（公网+私网）与超量解析结果必须整体拒绝，且默认策略拒绝私网。
#[test]
fn hr03_policy_validate_resolved_addrs_rejects_mixed_and_oversized_results() {
    let policy = OutboundPolicy::new(
        &[],
        Duration::from_millis(200),
        Duration::from_millis(200),
        4,
    )
    .unwrap();
    let public: SocketAddr = "8.8.8.8:443".parse().unwrap();
    let private: SocketAddr = "10.0.0.5:443".parse().unwrap();
    let mapped_private: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();

    assert!(matches!(
        policy.validate_resolved_addrs(&[]),
        Err(PolicyError::DnsFailed(_))
    ));
    assert!(policy.validate_resolved_addrs(&[public]).is_ok());
    assert!(matches!(
        policy.validate_resolved_addrs(&[public, private]),
        Err(PolicyError::Denied(_))
    ));
    assert!(matches!(
        policy.validate_resolved_addrs(&[public, mapped_private]),
        Err(PolicyError::Denied(_))
    ));

    let many: Vec<SocketAddr> = (0..17)
        .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, i as u8 + 1)), 80))
        .collect();
    assert!(matches!(
        policy.validate_resolved_addrs(&many),
        Err(PolicyError::DnsFailed(_))
    ));
}

/// 配置开关一致性：默认拒绝私网；显式窄范围例外只放行对应 CIDR（含 mapped 等价）。
#[test]
fn hr03_policy_explicit_cidr_exception_is_narrow_and_consistent() {
    let empty = OutboundPolicy::new(
        &[],
        Duration::from_millis(200),
        Duration::from_millis(200),
        4,
    )
    .unwrap();
    assert!(!empty.is_ip_allowed("127.0.0.1".parse().unwrap()));
    assert!(!empty.is_ip_allowed("::1".parse().unwrap()));
    assert!(!empty.is_ip_allowed("::ffff:127.0.0.1".parse().unwrap()));

    let narrow = OutboundPolicy::new(
        &["127.0.0.1/32".into()],
        Duration::from_millis(200),
        Duration::from_millis(200),
        4,
    )
    .unwrap();
    assert!(narrow.is_ip_allowed("127.0.0.1".parse().unwrap()));
    assert!(narrow.is_ip_allowed("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!narrow.is_ip_allowed("127.0.0.2".parse().unwrap()));
    assert!(!narrow.is_ip_allowed("10.0.0.1".parse().unwrap()));
    assert!(!narrow.is_ip_allowed("::1".parse().unwrap()));

    assert!(OutboundPolicy::new(
        &["not-a-cidr".into()],
        Duration::from_millis(200),
        Duration::from_millis(200),
        4,
    )
    .is_err());
}

/// 解析-连接绑定：域名解析得到的全部结果需校验，并实际连接到解析出的已批准地址。
#[tokio::test]
async fn hr03_policy_domain_resolve_and_connect_binds_approved_address() {
    let (echo4, echo6, echo_h) = spawn_dual_echo_same_port().await;
    assert_eq!(echo4.port(), echo6.port());
    let policy = OutboundPolicy::new(
        &["127.0.0.1/32".into(), "::1/128".into()],
        Duration::from_millis(500),
        Duration::from_secs(1),
        4,
    )
    .unwrap();
    let target = OpenTarget {
        addr: TargetAddr::Domain("localhost".into()),
        port: echo4.port(),
    };
    let (mut stream, _bound) = timeout(Duration::from_secs(2), policy.resolve_and_connect(&target))
        .await
        .expect("resolve_and_connect timed out")
        .expect("localhost should resolve and connect");
    let peer = stream.peer_addr().unwrap();
    assert_eq!(peer.port(), echo4.port());
    assert!(
        peer.ip() == echo4.ip() || peer.ip() == echo6.ip(),
        "connected peer {peer} was not one of the validated localhost results"
    );
    stream.write_all(b"bound-address-check").await.unwrap();
    let mut got = [0u8; 19];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"bound-address-check");

    // 缺少任一解析结果的例外时，混合结果必须整体拒绝（不连接其中任何地址）。
    let narrow = OutboundPolicy::new(
        &["127.0.0.1/32".into()],
        Duration::from_millis(500),
        Duration::from_secs(1),
        4,
    )
    .unwrap();
    let res = timeout(Duration::from_secs(2), narrow.resolve_and_connect(&target)).await;
    assert!(
        matches!(res, Ok(Err(PolicyError::Denied(_)))),
        "localhost mixed resolution must be denied when ::1 is not allowed: {res:?}"
    );
    echo_h.abort();
}

/// 服务端不得在云端解析目标域名：将不可解析域名原样转发给家庭端客户端。
#[tokio::test]
async fn hr03_server_forwards_domain_unresolved_to_home_client() {
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let srv_metrics = Metrics::new();
    let (srv_sd_tx, srv_sd_rx) = watch::channel(false);
    let srv_h = tokio::spawn(run_server(
        server_cfg(tunnel_port, socks_port, 30, 30, 5, 4, 4),
        test_psk(),
        None,
        srv_metrics.clone(),
        srv_sd_rx,
    ));
    assert!(wait_port_open(tunnel_port, Duration::from_secs(2)).await);
    let (target_tx, mut target_rx) = mpsc::unbounded_channel::<OpenTarget>();

    // 假家庭端客户端：完成 Noise 握手与 yamux 连接，接收控制流与业务流并回报 open_reply。
    let psk = test_psk();
    let fake_home = tokio::spawn(async move {
        let mut tcp = TcpStream::connect(("127.0.0.1", tunnel_port))
            .await
            .unwrap();
        let transport = timeout(Duration::from_secs(2), client_handshake(&mut tcp, &psk))
            .await
            .unwrap()
            .unwrap();
        let framed = NoiseFramedStream::new(tcp, transport);
        let mut conn: Connection<Compat<NoiseFramedStream<TcpStream>>> =
            Connection::new(framed.compat(), fake_yamux_config(4), Mode::Client);
        loop {
            let next = std::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await;
            let Some(Ok(stream)) = next else {
                break;
            };
            let mut stream = stream.compat();
            let target_tx = target_tx.clone();
            tokio::spawn(async move {
                let mut kind = [0u8; 1];
                if stream.read_exact(&mut kind).await.is_err() {
                    return;
                }
                match kind[0] {
                    MSG_STREAM_KIND_CONTROL => {
                        while let Ok((MSG_CTRL_PING, seq)) = read_ctrl_msg(&mut stream).await {
                            if write_ctrl_msg(&mut stream, MSG_CTRL_PONG, seq)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    MSG_STREAM_KIND_PROXY => {
                        let mut len_b = [0u8; 2];
                        if stream.read_exact(&mut len_b).await.is_err() {
                            return;
                        }
                        let dlen = u16::from_be_bytes(len_b) as usize;
                        if dlen == 0 || dlen > 260 {
                            return;
                        }
                        let mut buf = vec![0u8; dlen];
                        if stream.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        if let Ok(target) = OpenTarget::decode_after_kind(&buf) {
                            let _ = target_tx.send(target);
                            let reply = encode_open_reply(REP_SUCCEEDED, None);
                            if stream.write_all(&reply).await.is_err()
                                || stream.flush().await.is_err()
                            {
                                return;
                            }
                            let mut echo = [0u8; 512];
                            while let Ok(n) = stream.read(&mut echo).await {
                                if n == 0 {
                                    break;
                                }
                                if stream.write_all(&echo[..n]).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    assert!(
        wait_ready(&srv_metrics, 1, Duration::from_secs(3)).await,
        "fake home client session was not published"
    );
    let mut app = open_socks5(socks_port).await;
    let domain = TargetAddr::Domain("must-resolve-only-at-home.invalid".into());
    app.write_all(&encode_socks5_connect(&domain, 443))
        .await
        .unwrap();
    app.flush().await.unwrap();
    let forwarded = timeout(Duration::from_secs(2), target_rx.recv())
        .await
        .expect("server did not forward domain open request")
        .expect("target channel closed");
    assert_eq!(
        forwarded,
        OpenTarget {
            addr: TargetAddr::Domain("must-resolve-only-at-home.invalid".into()),
            port: 443,
        }
    );
    let (rep, _) = timeout(Duration::from_secs(2), read_socks5_reply(&mut app))
        .await
        .expect("SOCKS5 reply not received")
        .unwrap();
    assert_eq!(rep, REP_SUCCEEDED);
    drop(app);

    let _ = srv_sd_tx.send(true);
    let _ = timeout(Duration::from_secs(2), srv_h).await;
    fake_home.abort();
}

// ===========================================================================
// Item 5: bounded resources under malformed input storms / slow drip
// ===========================================================================

/// 大量半开隧道连接不得突破未认证并发上限，也不得饿死已有健康会话；
/// handshake_timeout 到期后名额释放，可再次接受新连接。
#[tokio::test]
async fn hr03_half_open_tunnel_storm_bounded_and_healthy_session_survives() {
    let (echo_addr, echo_h) = spawn_echo_v4().await;
    let tunnel_port = free_port().await;
    let socks_port = free_port().await;
    let env = start_env(
        server_cfg(tunnel_port, socks_port, 1, 1, 1, 4, 2),
        client_cfg(
            tunnel_port,
            vec![format!("{}/32", echo_addr.ip())],
            1,
            1,
            2,
            4,
        ),
    )
    .await;
    assert!(wait_ready(&env.cli_metrics, 1, Duration::from_secs(3)).await);
    assert!(wait_ready(&env.srv_metrics, 1, Duration::from_secs(3)).await);
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST);

    let mut attackers = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(("127.0.0.1", tunnel_port))
            .await
            .unwrap();
        s.write_all(&[FrameType::Handshake as u8]).await.unwrap();
        attackers.push(s);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 上限为 2：至少有 6 条超额连接必须已被服务端立即关闭。
    let mut still_open = 0usize;
    let mut closed = 0usize;
    for s in &mut attackers {
        let mut b = [0u8; 1];
        match timeout(Duration::from_millis(40), s.read(&mut b)).await {
            Err(_) => still_open += 1,
            Ok(Ok(0)) | Ok(Err(_)) => closed += 1,
            Ok(Ok(_)) => still_open += 1,
        }
    }
    assert!(
        still_open <= 2 && closed >= 6,
        "unauthenticated connection cap violated: open={still_open} closed={closed}"
    );

    // 风暴期间健康会话仍可精确传输。
    assert_eq!(
        socks_echo_roundtrip(
            env.socks_port,
            &target,
            echo_addr.port(),
            b"healthy-under-storm"
        )
        .await
        .unwrap(),
        b"healthy-under-storm"
    );
    assert_eq!(env.srv_metrics.generation(), 1);
    assert_eq!(env.srv_metrics.state(), SessionState::Ready);

    // 等待 handshake_timeout=1s 到期释放名额后，新连接应被重新接纳（保持半开不立即断开）。
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut fresh = TcpStream::connect(("127.0.0.1", tunnel_port))
        .await
        .unwrap();
    fresh
        .write_all(&[FrameType::Handshake as u8])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut b = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(150), fresh.read(&mut b))
            .await
            .is_err(),
        "permit was not released after handshake_timeout"
    );
    drop(fresh);
    for s in attackers {
        drop(s);
    }
    shutdown_env(env).await;
    echo_h.abort();
}

/// 畸形业务流初始头风暴：不越界分配、不泄漏业务流名额；随后合法业务流仍成功精确传输。
#[tokio::test]
async fn hr03_malformed_business_headers_release_permits_and_valid_stream_works() {
    let (echo_addr, echo_h) = spawn_echo_v4().await;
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
        let session = FakeSession::spawn(tcp, transport, 4);
        // 控制流保持合法心跳。
        let ctrl = session.open_stream().await;
        let mut ctrl = ctrl.compat();
        ctrl.write_all(&[MSG_STREAM_KIND_CONTROL]).await.unwrap();
        ctrl.flush().await.unwrap();
        let ctrl_task = tokio::spawn(async move {
            let mut seq = 1u64;
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            loop {
                ticker.tick().await;
                if write_ctrl_msg(&mut ctrl, MSG_CTRL_PING, seq).await.is_err() {
                    break;
                }
                let Ok(Ok((k, s))) =
                    timeout(Duration::from_millis(500), read_ctrl_msg(&mut ctrl)).await
                else {
                    break;
                };
                if k != MSG_CTRL_PONG || s != seq {
                    break;
                }
                seq += 1;
            }
        });

        // 打开两条畸形业务流（max_business_streams=2）：声明长度 65535 与错误 ATYP。
        let mut bad1 = session.open_stream().await.compat();
        bad1.write_all(&[MSG_STREAM_KIND_PROXY, 0xFF, 0xFF])
            .await
            .unwrap();
        bad1.flush().await.unwrap();
        let mut bad2 = session.open_stream().await.compat();
        // 长度 1 的负载是非法 ATYP 0x7F。
        bad2.write_all(&[MSG_STREAM_KIND_PROXY, 0x00, 0x01, 0x7F])
            .await
            .unwrap();
        bad2.flush().await.unwrap();
        // 两条畸形流必须被快速关闭（读端得到 EOF/错误）。
        let mut tmp = [0u8; 16];
        let r1 = timeout(Duration::from_millis(800), bad1.read(&mut tmp))
            .await
            .expect("oversized header stream not closed");
        assert!(matches!(r1, Ok(0) | Err(_)));
        // 非法 ATYP 会先收到通用失败 open_reply，随后流被关闭。
        let (rep_bad2, _) = timeout(
            Duration::from_millis(800),
            read_socks5_protocol_reply(&mut bad2),
        )
        .await
        .expect("bad ATYP stream got no failure reply")
        .unwrap();
        assert_eq!(rep_bad2, REP_GENERAL_FAILURE);
        let r2 = timeout(Duration::from_millis(800), bad2.read(&mut tmp))
            .await
            .expect("bad ATYP stream not closed");
        assert!(matches!(r2, Ok(0) | Err(_)));
        drop(bad1);
        drop(bad2);

        // 名额已释放：随后合法业务流应成功并字节精确回显。
        let mut good = session.open_stream().await.compat();
        good.write_all(&encode_proxy_open(
            &TargetAddr::Ipv4(Ipv4Addr::LOCALHOST),
            echo_addr.port(),
        ))
        .await
        .unwrap();
        good.flush().await.unwrap();
        let (rep, _) = timeout(
            Duration::from_secs(2),
            read_socks5_protocol_reply(&mut good),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(rep, REP_SUCCEEDED);
        let payload = b"after-malformed-storm";
        good.write_all(payload).await.unwrap();
        good.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), good.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, payload);
        ctrl_task.abort();
        drop(session);
    });

    let cli_metrics = Metrics::new();
    let (sd_tx, sd_rx) = watch::channel(false);
    let led = LedController::new(Path::new("/nonexistent/leds"), false);
    let cli_h = tokio::spawn(run_client(
        client_cfg(
            proxy_port,
            vec![format!("{}/32", echo_addr.ip())],
            1,
            1,
            1,
            2,
        ),
        test_psk(),
        cli_metrics.clone(),
        led,
        sd_rx,
    ));
    timeout(Duration::from_secs(8), fake_handle)
        .await
        .expect("fake malformed storm scenario timed out")
        .expect("fake malformed storm scenario panicked");
    let _ = shutdown_task(sd_tx, cli_h).await;
    assert!(wait_until(|| cli_metrics.active_streams() == 0, Duration::from_secs(1)).await);
    echo_h.abort();
}

/// 从 yamux 业务流读取家庭端返回的 open_reply（[rep][atyp][addr][port]，无另外前缀）。
async fn read_socks5_protocol_reply<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(u8, Option<SocketAddr>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let rep = hdr[0];
    let addr = match hdr[1] {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad open_reply atyp",
            ));
        }
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    let bound = if rep == REP_SUCCEEDED {
        Some(SocketAddr::new(addr, port))
    } else {
        None
    };
    Ok((rep, bound))
}

/// 慢速滴漏控制帧（每 100ms 1 字节）必须在单一总期限内超时，不能被逐字节续期。
#[tokio::test]
async fn hr03_slow_drip_control_frame_times_out_bounded() {
    let (mut reader, mut writer) = tokio::io::duplex(64);
    let writer_task = tokio::spawn(async move {
        for b in [MSG_CTRL_PING, 0, 0, 0, 0, 0, 0, 0, 1] {
            if writer.write_all(&[b]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let at = tokio::time::Instant::now();
    let err = timeout(
        Duration::from_millis(500),
        read_ctrl_msg_timeout(&mut reader, Duration::from_millis(250)),
    )
    .await
    .expect("read_ctrl_msg_timeout did not return within outer bound")
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        at.elapsed() <= Duration::from_millis(450),
        "slow drip extended timeout: {:?}",
        at.elapsed()
    );
    writer_task.abort();
}

// 防止误用未使用常量/导入（同时锁定协议边界值）。
#[test]
fn hr03_protocol_bounds_are_consistent() {
    const {
        assert!(MAX_CIPHERTEXT_RECORD_LEN == 16 * 1024 + 16);
        assert!(MAX_HANDSHAKE_FRAME_LEN < MAX_CIPHERTEXT_RECORD_LEN);
    }
}
