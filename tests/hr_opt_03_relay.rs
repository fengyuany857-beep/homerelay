use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use homerelay::config::parse_psk_hex;
use homerelay::crypto::{client_handshake, server_handshake, ReplayCache};
use homerelay::io_adapter::NoiseFramedStream;
use homerelay::led::{LedController, LedMode};
use homerelay::metrics::Metrics;
use homerelay::relay::relay_bidirectional;

fn test_psk() -> Zeroizing<[u8; 32]> {
    parse_psk_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("valid test psk")
}

async fn noise_pair_over_duplex(
    raw_capacity: usize,
) -> (
    NoiseFramedStream<DuplexStream>,
    NoiseFramedStream<DuplexStream>,
) {
    let (mut raw_a, mut raw_b) = tokio::io::duplex(raw_capacity);
    let psk_a = test_psk();
    let psk_b = test_psk();
    let cache = ReplayCache::new(16);
    let (cli, srv) = tokio::join!(
        client_handshake(&mut raw_a, &psk_a),
        server_handshake(&mut raw_b, &psk_b, &cache),
    );
    (
        NoiseFramedStream::new(raw_a, cli.expect("client handshake")),
        NoiseFramedStream::new(raw_b, srv.expect("server handshake")),
    )
}

fn json_u64(metrics: &Metrics, field: &str) -> u64 {
    let json = metrics.to_status_json();
    let needle = format!("\"{field}\":");
    json.split(&needle)
        .nth(1)
        .unwrap_or_else(|| panic!("field {field} missing in {json}"))
        .split([',', '}'])
        .next()
        .expect("field value")
        .parse()
        .expect("field is integer")
}

async fn wait_metrics<F: FnMut(&Metrics) -> bool>(
    metrics: &Metrics,
    mut cond: F,
    limit: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if cond(metrics) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

/// 只在 flush 时才把已接受字节写入下游的 AsyncWrite 包装器（模拟用户态缓冲）。
/// 用于验证 relay 不能假定 write_all 已把字节送达对端。
struct FlushGate<S> {
    inner: S,
    pending: Vec<u8>,
    flush_calls: Arc<AtomicUsize>,
}

impl<S> FlushGate<S> {
    fn new(inner: S) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                inner,
                pending: Vec::new(),
                flush_calls: calls.clone(),
            },
            calls,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FlushGate<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, dst)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FlushGate<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending.extend_from_slice(src);
        Poll::Ready(Ok(src.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.flush_calls.fetch_add(1, Ordering::SeqCst);
        loop {
            if this.pending.is_empty() {
                return Pin::new(&mut this.inner).poll_flush(cx);
            }
            match Pin::new(&mut this.inner).poll_write(cx, &this.pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "downstream wrote zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.pending.drain(..n);
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.get_mut().inner).poll_shutdown(cx),
        }
    }
}

#[derive(Clone, Copy)]
enum ReadMode {
    Eof,
    Error(io::ErrorKind),
    Pending,
}

#[derive(Clone, Copy)]
enum WriteMode {
    AcceptAll,
    Error(io::ErrorKind),
}

/// 可注入读/写/flush/shutdown 错误或阻塞的测试流。
struct FaultyIo {
    read_mode: ReadMode,
    write_mode: WriteMode,
    flush_error: Option<io::ErrorKind>,
    shutdown_error: Option<io::ErrorKind>,
    flush_calls: Arc<AtomicUsize>,
}

impl FaultyIo {
    fn new(read_mode: ReadMode, write_mode: WriteMode) -> Self {
        Self {
            read_mode,
            write_mode,
            flush_error: None,
            shutdown_error: None,
            flush_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn flush_error(mut self, kind: io::ErrorKind) -> Self {
        self.flush_error = Some(kind);
        self
    }

    fn shutdown_error(mut self, kind: io::ErrorKind) -> Self {
        self.shutdown_error = Some(kind);
        self
    }
}

impl AsyncRead for FaultyIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.read_mode {
            ReadMode::Eof => Poll::Ready(Ok(())),
            ReadMode::Error(kind) => Poll::Ready(Err(io::Error::new(kind, "injected read error"))),
            ReadMode::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for FaultyIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.write_mode {
            WriteMode::AcceptAll => Poll::Ready(Ok(src.len())),
            WriteMode::Error(kind) => {
                Poll::Ready(Err(io::Error::new(kind, "injected write error")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_calls.fetch_add(1, Ordering::SeqCst);
        match self.flush_error {
            Some(kind) => Poll::Ready(Err(io::Error::new(kind, "injected flush error"))),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.shutdown_error {
            Some(kind) => Poll::Ready(Err(io::Error::new(kind, "injected shutdown error"))),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// 只接受固定字节数后永久 Pending（或返回指定错误）的测试写入端。
struct PartialWriteIo {
    limit: usize,
    accepted: Arc<AtomicUsize>,
    error_after_limit: Option<io::ErrorKind>,
}

impl PartialWriteIo {
    fn new(limit: usize, error_after_limit: Option<io::ErrorKind>) -> (Self, Arc<AtomicUsize>) {
        let accepted = Arc::new(AtomicUsize::new(0));
        (
            Self {
                limit,
                accepted: accepted.clone(),
                error_after_limit,
            },
            accepted,
        )
    }
}

impl AsyncRead for PartialWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PartialWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let used = self.accepted.load(Ordering::SeqCst);
        if used < self.limit && !src.is_empty() {
            let n = (self.limit - used).min(src.len());
            self.accepted.fetch_add(n, Ordering::SeqCst);
            return Poll::Ready(Ok(n));
        }
        match self.error_after_limit {
            Some(kind) => Poll::Ready(Err(io::Error::new(kind, "injected write error"))),
            None => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A-原失败例：交互式请求/响应且无 EOF，底层小容量通道触发 NoiseFramedStream 部分写；
/// 若 relay 不在每块后 flush，已接受的明文帧尾永久滞留，对端收不到完整记录。
#[tokio::test]
async fn hr_opt_03a_interactive_request_response_without_eof_delivers_promptly() {
    let (a_relay, mut app) = tokio::io::duplex(4096);
    let (tunnel_relay, mut tunnel_remote) = noise_pair_over_duplex(128).await;
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        tunnel_relay,
        8192,
        metrics.clone(),
        None,
    ));

    let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let remote = tokio::spawn(async move {
        let mut got = vec![0u8; expected.len()];
        timeout(Duration::from_secs(2), tunnel_remote.read_exact(&mut got))
            .await
            .expect("remote did not receive request")
            .expect("remote request read failed");
        assert_eq!(got, expected);
        tunnel_remote
            .write_all(&got)
            .await
            .expect("remote response write failed");
        tunnel_remote.flush().await.expect("remote flush failed");
        Ok::<(), io::Error>(())
    });

    app.write_all(&payload).await.unwrap();
    app.flush().await.unwrap();
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(2), app.read_exact(&mut got))
        .await
        .expect("app did not receive interactive response")
        .expect("app response read failed");
    assert_eq!(got, payload);

    timeout(Duration::from_secs(2), remote)
        .await
        .expect("remote task hung")
        .expect("remote task panicked")
        .expect("remote returned error");
    relay.abort();
    let _ = relay.await;
}

/// A-绕过例：底层 writer 在 write_all 时完整接受数据但仅在 flush 时下发；
/// 即使没有 Noise 部分写路径，不 flush 也会导致单次小请求滞留。
#[tokio::test]
async fn hr_opt_03a_single_small_request_after_idle_flushes_to_peer() {
    let (a_relay, mut app) = tokio::io::duplex(4096);
    let (b_inner, mut remote) = tokio::io::duplex(4096);
    let (b_gate, flush_calls) = FlushGate::new(b_inner);
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        b_gate,
        1024,
        metrics.clone(),
        None,
    ));

    // 模拟长时间空闲后的单次小请求。
    sleep(Duration::from_millis(120)).await;
    let req = b"single-small-request-after-idle".to_vec();
    app.write_all(&req).await.unwrap();
    app.flush().await.unwrap();

    let mut got_req = vec![0u8; req.len()];
    timeout(Duration::from_secs(2), remote.read_exact(&mut got_req))
        .await
        .expect("request stuck without flush")
        .expect("remote read failed");
    assert_eq!(got_req, req, "request bytes corrupted");

    let resp = b"response-after-single-idle-request";
    remote.write_all(resp).await.unwrap();
    remote.flush().await.unwrap();
    let mut got_resp = vec![0u8; resp.len()];
    timeout(Duration::from_secs(2), app.read_exact(&mut got_resp))
        .await
        .expect("response stuck without flush")
        .expect("app read failed");
    assert_eq!(&got_resp, resp);
    assert!(
        flush_calls.load(Ordering::SeqCst) > 0,
        "relay must flush before expecting delivery"
    );
    relay.abort();
    let _ = relay.await;
}

/// A：flush 错误（流保持打开，无 EOF）必须立即传播，不能被忽略。
#[tokio::test]
async fn hr_opt_03a_material_flush_error_is_propagated() {
    let (mut app, a_relay) = tokio::io::duplex(1024);
    app.write_all(b"flush-must-fail").await.unwrap();
    let b =
        FaultyIo::new(ReadMode::Eof, WriteMode::AcceptAll).flush_error(io::ErrorKind::BrokenPipe);
    let res = timeout(
        Duration::from_millis(500),
        relay_bidirectional(a_relay, b, 1024, Metrics::new(), None),
    )
    .await
    .expect("relay did not return promptly on flush error")
    .expect_err("flush error must be propagated");
    assert_eq!(res.kind(), io::ErrorKind::BrokenPipe);
}

/// A：EOF 半关闭时的 flush/shutdown 错误必须传播，不能被 `let _ =` 吞掉。
#[tokio::test]
async fn hr_opt_03a_material_shutdown_and_eof_flush_errors_are_propagated() {
    // flush 错误（EOF 路径）
    {
        let (mut app, a_relay) = tokio::io::duplex(1024);
        app.write_all(b"abc").await.unwrap();
        app.shutdown().await.unwrap();
        let b = FaultyIo::new(ReadMode::Eof, WriteMode::AcceptAll)
            .flush_error(io::ErrorKind::ConnectionReset);
        let res = timeout(
            Duration::from_millis(500),
            relay_bidirectional(a_relay, b, 1024, Metrics::new(), None),
        )
        .await
        .expect("relay hung on eof flush error")
        .expect_err("eof flush error must be propagated");
        assert_eq!(res.kind(), io::ErrorKind::ConnectionReset);
    }
    // shutdown 错误（EOF 路径）
    {
        let (mut app, a_relay) = tokio::io::duplex(1024);
        app.write_all(b"abc").await.unwrap();
        app.shutdown().await.unwrap();
        let b = FaultyIo::new(ReadMode::Eof, WriteMode::AcceptAll)
            .shutdown_error(io::ErrorKind::NotConnected);
        let res = timeout(
            Duration::from_millis(500),
            relay_bidirectional(a_relay, b, 1024, Metrics::new(), None),
        )
        .await
        .expect("relay hung on shutdown error")
        .expect_err("shutdown error must be propagated");
        assert_eq!(res.kind(), io::ErrorKind::NotConnected);
    }
}

/// A：任一方向出现错误时，另一方向即使仍在阻塞等待也不得无限拖延整个 relay。
#[tokio::test]
async fn hr_opt_03a_direction_error_does_not_strand_other_direction() {
    // 读方向错误 + 另一方向永久 Pending
    {
        let a = FaultyIo::new(
            ReadMode::Error(io::ErrorKind::ConnectionReset),
            WriteMode::AcceptAll,
        );
        let b = FaultyIo::new(ReadMode::Pending, WriteMode::AcceptAll);
        let res = timeout(
            Duration::from_millis(400),
            relay_bidirectional(a, b, 1024, Metrics::new(), None),
        )
        .await
        .expect("relay stranded after read error")
        .expect_err("read error must propagate");
        assert_eq!(res.kind(), io::ErrorKind::ConnectionReset);
    }
    // 写方向错误 + 另一方向永久 Pending（绕过：错误发生在 write 侧而非 read 侧）
    {
        let (mut app, a_relay) = tokio::io::duplex(1024);
        app.write_all(b"write-must-fail").await.unwrap();
        let b = FaultyIo::new(
            ReadMode::Pending,
            WriteMode::Error(io::ErrorKind::BrokenPipe),
        );
        let res = timeout(
            Duration::from_millis(400),
            relay_bidirectional(a_relay, b, 1024, Metrics::new(), None),
        )
        .await
        .expect("relay stranded after write error")
        .expect_err("write error must propagate");
        assert_eq!(res.kind(), io::ErrorKind::BrokenPipe);
    }
}

/// A-合法对照：真实 TCP 半关闭（FIN）传播；请求方向 EOF 后响应方向仍可完整返回。
#[tokio::test]
async fn hr_opt_03a_tcp_half_close_preserves_response_direction() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut req = Vec::new();
        sock.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"half-close-request");
        sock.write_all(b"half-close-response").await.unwrap();
        sock.flush().await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let metrics = Metrics::new();
    let m_relay = metrics.clone();
    let proxy_task = tokio::spawn(async move {
        let (app_conn, _) = proxy_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(echo_addr).await.unwrap();
        relay_bidirectional(app_conn, upstream, 4096, m_relay, None).await
    });

    let mut app = TcpStream::connect(proxy_addr).await.unwrap();
    app.write_all(b"half-close-request").await.unwrap();
    app.flush().await.unwrap();
    app.shutdown().await.unwrap();
    let mut resp = Vec::new();
    timeout(Duration::from_secs(2), app.read_to_end(&mut resp))
        .await
        .expect("app response read timed out")
        .expect("app response read failed");
    assert_eq!(resp, b"half-close-response");

    let (up, down) = timeout(Duration::from_secs(2), proxy_task)
        .await
        .expect("relay task timed out")
        .expect("relay task panicked")
        .expect("relay returned error");
    assert_eq!(up, b"half-close-request".len() as u64);
    assert_eq!(down, b"half-close-response".len() as u64);
    assert!(metrics.to_status_json().contains("\"bytes_up\":18"));
    assert!(metrics.to_status_json().contains("\"bytes_down\":19"));
    echo_task.await.unwrap();
}

/// A-合法对照：慢读者 + 小容量底层通道下的背压，两个方向仍按字节精确且持续推进。
#[tokio::test]
async fn hr_opt_03a_slow_reader_backpressure_preserves_bytes_and_progress() {
    let (a_relay, mut app) = tokio::io::duplex(8192);
    let (tunnel_relay, mut tunnel_remote) = noise_pair_over_duplex(128).await;
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        tunnel_relay,
        8192,
        metrics.clone(),
        None,
    ));

    let payload: Vec<u8> = (0..48 * 1024u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let remote = tokio::spawn(async move {
        let mut got = vec![0u8; expected.len()];
        // 模拟慢读者：每 1 KiB 停顿一下。
        for chunk in got.chunks_mut(1024) {
            timeout(Duration::from_secs(3), tunnel_remote.read_exact(chunk))
                .await
                .expect("slow remote read timed out")
                .expect("slow remote read failed");
            sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(got, expected);
        tunnel_remote
            .write_all(&got)
            .await
            .expect("slow remote echo write failed");
        tunnel_remote
            .flush()
            .await
            .expect("slow remote flush failed");
        Ok::<(), io::Error>(())
    });

    let (mut ar, mut aw) = tokio::io::split(&mut app);
    let write_payload = payload.clone();
    let read_len = payload.len();
    timeout(Duration::from_secs(5), async move {
        let write_task = async move {
            aw.write_all(&write_payload).await.unwrap();
            aw.flush().await.unwrap();
        };
        let read_task = async move {
            let mut got = vec![0u8; read_len];
            ar.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload);
        };
        tokio::join!(write_task, read_task);
    })
    .await
    .expect("slow reader roundtrip timed out");

    timeout(Duration::from_secs(3), remote)
        .await
        .expect("remote task hung")
        .expect("remote task panicked")
        .expect("remote returned error");
    relay.abort();
    let _ = relay.await;
}

/// A-合法对照：多路并发交互流量同时进行，互不串扰且按字节精确。
#[tokio::test]
async fn hr_opt_03a_concurrent_interactive_relays_preserve_bytes() {
    let mut handles = Vec::new();
    for stream_id in 0..3u8 {
        handles.push(tokio::spawn(async move {
            let (a_relay, mut app) = tokio::io::duplex(4096);
            let (tunnel_relay, mut tunnel_remote) = noise_pair_over_duplex(128).await;
            let metrics = Metrics::new();
            let relay = tokio::spawn(relay_bidirectional(
                a_relay,
                tunnel_relay,
                4096,
                metrics.clone(),
                None,
            ));
            let remote = tokio::spawn(async move {
                for round in 0..3u8 {
                    let mut buf = vec![0u8; 320];
                    timeout(Duration::from_secs(3), tunnel_remote.read_exact(&mut buf))
                        .await
                        .expect("concurrent remote read timed out")
                        .expect("concurrent remote read failed");
                    // 回显并附加轮次/流标识用于顺序校验。
                    buf[0] = stream_id;
                    buf[1] = round;
                    tunnel_remote.write_all(&buf).await.unwrap();
                    tunnel_remote.flush().await.unwrap();
                }
            });
            for round in 0..3u8 {
                let mut req: Vec<u8> = (0..320u32)
                    .map(|i| ((i + stream_id as u32 * 37 + round as u32 * 11) % 251) as u8)
                    .collect();
                req[0] = stream_id;
                req[1] = round;
                app.write_all(&req).await.unwrap();
                app.flush().await.unwrap();
                let mut got = vec![0u8; req.len()];
                timeout(Duration::from_secs(3), app.read_exact(&mut got))
                    .await
                    .expect("concurrent app read timed out")
                    .expect("concurrent app read failed");
                assert_eq!(got, req);
            }
            timeout(Duration::from_secs(2), remote)
                .await
                .expect("concurrent remote hung")
                .expect("concurrent remote panicked");
            relay.abort();
            let _ = relay.await;
        }));
    }
    for handle in handles {
        timeout(Duration::from_secs(8), handle)
            .await
            .expect("concurrent relay task timed out")
            .expect("concurrent relay task panicked");
    }
}

/// B-原失败例：长连接低速率流量在首个块之后不足 64 KiB 时，计数长期不发布；
/// 修复后双向 pending 字节必须在有界时间内发布到状态计数器。
#[tokio::test]
async fn hr_opt_03b_low_rate_long_lived_stream_publishes_within_bounded_time() {
    let (a_relay, mut app) = tokio::io::duplex(4096);
    let (b_relay, mut remote) = tokio::io::duplex(4096);
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        b_relay,
        8192,
        metrics.clone(),
        None,
    ));

    // 第一批小流量（触发候选实现的一次性 marked_first 提交）。
    app.write_all(&[0x11u8; 100]).await.unwrap();
    let mut got = [0u8; 100];
    timeout(Duration::from_secs(1), remote.read_exact(&mut got))
        .await
        .expect("first up chunk timed out")
        .expect("first up chunk failed");
    remote.write_all(&[0x22u8; 120]).await.unwrap();
    let mut got_dn = [0u8; 120];
    timeout(Duration::from_secs(1), app.read_exact(&mut got_dn))
        .await
        .expect("first down chunk timed out")
        .expect("first down chunk failed");

    // 等第一个发布周期过去，再发送低于 64 KiB 的后续流量并保持连接打开。
    sleep(Duration::from_millis(300)).await;
    app.write_all(&[0x33u8; 100]).await.unwrap();
    let mut got2 = [0u8; 100];
    timeout(Duration::from_secs(1), remote.read_exact(&mut got2))
        .await
        .expect("second up chunk timed out")
        .expect("second up chunk failed");
    remote.write_all(&[0x44u8; 130]).await.unwrap();
    let mut got_dn2 = [0u8; 130];
    timeout(Duration::from_secs(1), app.read_exact(&mut got_dn2))
        .await
        .expect("second down chunk timed out")
        .expect("second down chunk failed");

    // 连接仍保持打开，无 EOF；修复后应在有界时间（< 1s）内发布累计字节数。
    let ok = wait_metrics(
        &metrics,
        |m| json_u64(m, "bytes_up") == 200 && json_u64(m, "bytes_down") == 250,
        Duration::from_millis(900),
    )
    .await;
    assert!(
        ok,
        "low-rate pending bytes not published in bounded time: {}",
        metrics.to_status_json()
    );
    relay.abort();
    let _ = relay.await;
}

/// B-阈值边界：恰好 64 KiB 的流量应通过字节阈值立即发布，不依赖时间轮询。
#[tokio::test]
async fn hr_opt_03b_threshold_boundary_publishes_exact_bytes() {
    let (a_relay, mut app) = tokio::io::duplex(256 * 1024);
    let (b_relay, mut remote) = tokio::io::duplex(256 * 1024);
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        b_relay,
        8192,
        metrics.clone(),
        None,
    ));

    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let remote_task = tokio::spawn(async move {
        let mut got = vec![0u8; expected.len()];
        timeout(Duration::from_secs(3), remote.read_exact(&mut got))
            .await
            .expect("threshold upload read timed out")
            .expect("threshold upload read failed");
        assert_eq!(got, expected);
        // 反向也发送恰好 64 KiB。
        remote.write_all(&got).await.unwrap();
    });

    app.write_all(&payload).await.unwrap();
    let mut app_got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), app.read_exact(&mut app_got))
        .await
        .expect("threshold download read timed out")
        .expect("threshold download read failed");
    assert_eq!(app_got, payload);
    timeout(Duration::from_secs(3), remote_task)
        .await
        .expect("threshold remote task hung")
        .expect("threshold remote task panicked");

    // 不等待 250ms 时间发布：阈值发布应已使两个方向精确等于 65536。
    assert!(
        wait_metrics(
            &metrics,
            |m| json_u64(m, "bytes_up") == 65_536 && json_u64(m, "bytes_down") == 65_536,
            Duration::from_millis(100),
        )
        .await,
        "threshold boundary not published exactly: {}",
        metrics.to_status_json()
    );
    relay.abort();
    let _ = relay.await;
}

/// B-绕过例：取消/丢弃 relay 任务时，尚未发布的本地 pending 也必须提交且不重复计数。
#[tokio::test]
async fn hr_opt_03b_cancellation_commits_pending_without_double_count() {
    let (a_relay, mut app) = tokio::io::duplex(4096);
    let (b_relay, mut remote) = tokio::io::duplex(4096);
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        b_relay,
        8192,
        metrics.clone(),
        None,
    ));

    // 每个方向先发送一块（候选会立即提交第一块），再发送一块进入 pending。
    app.write_all(&[0x01u8; 100]).await.unwrap();
    let mut got_up1 = [0u8; 100];
    timeout(Duration::from_secs(1), remote.read_exact(&mut got_up1))
        .await
        .expect("up1 timed out")
        .expect("up1 failed");
    remote.write_all(&[0x02u8; 110]).await.unwrap();
    let mut got_dn1 = [0u8; 110];
    timeout(Duration::from_secs(1), app.read_exact(&mut got_dn1))
        .await
        .expect("dn1 timed out")
        .expect("dn1 failed");

    app.write_all(&[0x03u8; 200]).await.unwrap();
    let mut got_up2 = [0u8; 200];
    timeout(Duration::from_secs(1), remote.read_exact(&mut got_up2))
        .await
        .expect("up2 timed out")
        .expect("up2 failed");
    remote.write_all(&[0x04u8; 220]).await.unwrap();
    let mut got_dn2 = [0u8; 220];
    timeout(Duration::from_secs(1), app.read_exact(&mut got_dn2))
        .await
        .expect("dn2 timed out")
        .expect("dn2 failed");

    // 第二块已成功送达对端但尚未达到 64 KiB 阈值；立即取消任务。
    relay.abort();
    let _ = relay.await;

    assert!(
        wait_metrics(
            &metrics,
            |m| json_u64(m, "bytes_up") == 300 && json_u64(m, "bytes_down") == 330,
            Duration::from_millis(200),
        )
        .await,
        "pending bytes lost on cancellation/drop: {}",
        metrics.to_status_json()
    );
    sleep(Duration::from_millis(50)).await;
    assert_eq!(json_u64(&metrics, "bytes_up"), 300);
    assert_eq!(json_u64(&metrics, "bytes_down"), 330);
}

/// B：部分写被接受后取消，已接受字节必须计入且不能重复计数。
#[tokio::test]
async fn hr_opt_03b_partial_write_then_cancel_counts_accepted_bytes() {
    let (a_relay, mut app) = tokio::io::duplex(4096);
    let (b_partial, accepted) = PartialWriteIo::new(50, None);
    let metrics = Metrics::new();
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        b_partial,
        8192,
        metrics.clone(),
        None,
    ));

    app.write_all(&[0x55u8; 200]).await.unwrap();
    timeout(Duration::from_secs(1), async {
        loop {
            if accepted.load(Ordering::SeqCst) == 50 {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("partial write was not accepted");
    relay.abort();
    let _ = relay.await;

    assert!(
        wait_metrics(
            &metrics,
            |m| json_u64(m, "bytes_up") == 50,
            Duration::from_millis(200),
        )
        .await,
        "partial accepted bytes not committed on cancel: {}",
        metrics.to_status_json()
    );
    sleep(Duration::from_millis(50)).await;
    assert_eq!(json_u64(&metrics, "bytes_up"), 50);
}

/// B：部分写后底层写错误，已接受字节仍计入，错误必须返回。
#[tokio::test]
async fn hr_opt_03b_partial_write_then_error_counts_accepted_bytes() {
    let (a_relay, mut app) = tokio::io::duplex(4096);
    let (b_partial, _accepted) = PartialWriteIo::new(50, Some(io::ErrorKind::BrokenPipe));
    let metrics = Metrics::new();
    app.write_all(&[0x66u8; 200]).await.unwrap();
    let res = timeout(
        Duration::from_secs(1),
        relay_bidirectional(a_relay, b_partial, 8192, metrics.clone(), None),
    )
    .await
    .expect("relay hung after partial write error")
    .expect_err("write error must propagate");
    assert_eq!(res.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        json_u64(&metrics, "bytes_up"),
        50,
        "partial accepted bytes before error must be counted exactly once"
    );
    sleep(Duration::from_millis(50)).await;
    assert_eq!(json_u64(&metrics, "bytes_up"), 50);
}

/// B-合法对照：正常 EOF 结束时累计值精确且状态 JSON 多次查询保持稳定；
/// 多个并发 relay 共享同一 Metrics 时合计无重复计数。
#[tokio::test]
async fn hr_opt_03b_normal_completion_and_shared_metrics_are_exact() {
    let metrics = Metrics::new();
    let mut handles = Vec::new();
    for stream_id in 0..2u8 {
        let m = metrics.clone();
        handles.push(tokio::spawn(async move {
            let (a_relay, mut app) = tokio::io::duplex(4096);
            let (b_relay, mut remote) = tokio::io::duplex(4096);
            let relay = tokio::spawn(relay_bidirectional(a_relay, b_relay, 1024, m, None));
            let up_len = 300 + stream_id as usize * 10;
            let dn_len = 400 + stream_id as usize * 10;
            let up = vec![stream_id + 1; up_len];
            let dn = vec![stream_id + 2; dn_len];
            let dn_remote = dn.clone();
            let remote_task = tokio::spawn(async move {
                let mut got = vec![0u8; up_len];
                timeout(Duration::from_secs(2), remote.read_exact(&mut got))
                    .await
                    .expect("normal up read timed out")
                    .expect("normal up read failed");
                assert_eq!(got, up);
                remote.write_all(&dn_remote).await.unwrap();
                remote.shutdown().await.unwrap();
            });
            let dn_expected = dn.clone();
            let (mut ar, mut aw) = tokio::io::split(&mut app);
            let up_clone = vec![stream_id + 1; up_len];
            timeout(Duration::from_secs(3), async {
                let w = async move {
                    aw.write_all(&up_clone).await.unwrap();
                    aw.shutdown().await.unwrap();
                };
                let r = async move {
                    let mut got = vec![0u8; dn_len];
                    ar.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, dn_expected);
                };
                tokio::join!(w, r);
            })
            .await
            .expect("normal completion roundtrip timed out");
            timeout(Duration::from_secs(2), remote_task)
                .await
                .expect("normal remote task hung")
                .expect("normal remote task panicked");
            let (res_up, res_dn) = timeout(Duration::from_secs(2), relay)
                .await
                .expect("normal relay task hung")
                .expect("normal relay task panicked")
                .expect("normal relay returned error");
            assert_eq!(res_up as usize, up_len);
            assert_eq!(res_dn as usize, dn_len);
        }));
    }
    for h in handles {
        timeout(Duration::from_secs(5), h)
            .await
            .expect("shared metrics relay timed out")
            .expect("shared metrics relay panicked");
    }
    // 两路合计：up = 300+310 = 610，down = 400+410 = 810。
    assert_eq!(json_u64(&metrics, "bytes_up"), 610);
    assert_eq!(json_u64(&metrics, "bytes_down"), 810);
    for _ in 0..5 {
        assert_eq!(json_u64(&metrics, "bytes_up"), 610);
        assert_eq!(json_u64(&metrics, "bytes_down"), 810);
    }
}

fn fake_led_name(color: &str) -> &'static str {
    match color {
        "red" => "onecloud:red:alive",
        "blue" => "onecloud:blue:alive",
        "green" => "onecloud:green:alive",
        other => panic!("unknown led color {other}"),
    }
}

fn make_fake_led_root(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "homerelay-opt03c-{}-{}-{}",
        std::process::id(),
        tag,
        seq
    ));
    let _ = std::fs::remove_dir_all(&root);
    for color in ["red", "blue", "green"] {
        let dir = root.join(fake_led_name(color));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("brightness"), "0\n").unwrap();
    }
    root
}

fn read_brightness(root: &Path, color: &str) -> String {
    std::fs::read_to_string(root.join(fake_led_name(color)).join("brightness"))
        .unwrap()
        .trim()
        .to_string()
}

async fn spawn_led_relay(
    led: Arc<LedController>,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<io::Result<(u64, u64)>>,
    tokio::task::JoinHandle<()>,
) {
    let (a_relay, app) = tokio::io::duplex(4096);
    let (b_relay, mut remote) = tokio::io::duplex(4096);
    let relay = tokio::spawn(relay_bidirectional(
        a_relay,
        b_relay,
        1024,
        Metrics::new(),
        Some(led),
    ));
    let remote_task = tokio::spawn(async move {
        loop {
            let mut buf = [0u8; 8];
            match remote.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if remote.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (app, relay, remote_task)
}

async fn led_echo_round(app: &mut DuplexStream, byte: u8) {
    let data = [byte; 8];
    app.write_all(&data).await.unwrap();
    let mut got = [0u8; 8];
    timeout(Duration::from_secs(1), app.read_exact(&mut got))
        .await
        .expect("LED traffic roundtrip timed out")
        .expect("LED traffic roundtrip read failed");
    assert_eq!(got, data);
}

/// C-原失败例：连续低速率流量跨越 > 1500 ms 窗口时，绿灯不得因 64 KiB 阈值未达而熄灭；
/// 停止流量后真实空闲必须按窗口熄灭绿灯。
#[tokio::test]
async fn hr_opt_03c_continuous_low_rate_traffic_keeps_green_on_until_idle() {
    let root = make_fake_led_root("lowrate");
    let led = LedController::new(&root, true);
    led.set_mode(LedMode::Ready);
    led.apply_once();
    assert_eq!(read_brightness(&root, "blue"), "1");
    assert_eq!(read_brightness(&root, "green"), "0");

    let (sd_tx, sd_rx) = watch::channel(false);
    let led_task = tokio::spawn({
        let l = led.clone();
        async move { l.run(sd_rx).await }
    });
    let (mut app, relay, remote_task) = spawn_led_relay(led.clone()).await;

    let start = tokio::time::Instant::now();
    let mut checked_during = false;
    let mut round = 0u8;
    while start.elapsed() < Duration::from_millis(3200) {
        round = round.wrapping_add(1);
        led_echo_round(&mut app, round).await;
        if !checked_during && start.elapsed() >= Duration::from_millis(2700) {
            assert_eq!(
                read_brightness(&root, "green"),
                "1",
                "continuous low-rate traffic wrongly appeared idle after {}ms",
                start.elapsed().as_millis()
            );
            checked_during = true;
        }
        sleep(Duration::from_millis(180)).await;
    }
    assert!(checked_during, "did not sample during traffic window");

    // 停止流量，保持 Ready，等待真实空闲超过 LED 窗口与采样周期。
    drop(app);
    relay.abort();
    let _ = relay.await;
    remote_task.abort();
    let _ = remote_task.await;
    sleep(Duration::from_millis(2300)).await;
    assert_eq!(
        read_brightness(&root, "green"),
        "0",
        "genuine inactivity must turn green LED off"
    );

    let _ = sd_tx.send(true);
    let _ = timeout(Duration::from_secs(1), led_task).await;
    let _ = std::fs::remove_dir_all(&root);
}

/// C-绕过例：跨多个重叠/重连 relay 会话的持续低速流量，仍不得在任一旧会话停止发光后误判空闲。
#[tokio::test]
async fn hr_opt_03c_overlapping_reconnected_low_rate_traffic_keeps_green_on() {
    let root = make_fake_led_root("overlap");
    let led = LedController::new(&root, true);
    led.set_mode(LedMode::Ready);
    led.apply_once();
    assert_eq!(read_brightness(&root, "green"), "0");

    let start = tokio::time::Instant::now();
    let (mut app1, relay1, remote1) = spawn_led_relay(led.clone()).await;
    while start.elapsed() < Duration::from_millis(850) {
        led_echo_round(&mut app1, 1).await;
        sleep(Duration::from_millis(150)).await;
    }
    drop(app1);
    relay1.abort();
    let _ = relay1.await;
    remote1.abort();
    let _ = remote1.await;

    // 新 relay 会话接续低速流量；旧会话的首次活动标记会在一段时间后过期，
    // 若 LED 仍与 64 KiB 阈值耦合则绿灯会错误熄灭。
    let (mut app2, relay2, remote2) = spawn_led_relay(led.clone()).await;
    let mut checked = false;
    while start.elapsed() < Duration::from_millis(2800) {
        led_echo_round(&mut app2, 2).await;
        if !checked && start.elapsed() >= Duration::from_millis(2600) {
            led.apply_once();
            assert_eq!(
                read_brightness(&root, "green"),
                "1",
                "overlapping low-rate relay traffic appeared idle after {}ms",
                start.elapsed().as_millis()
            );
            checked = true;
        }
        sleep(Duration::from_millis(150)).await;
    }
    assert!(checked, "did not sample overlapping traffic window");

    drop(app2);
    relay2.abort();
    let _ = relay2.await;
    remote2.abort();
    let _ = remote2.await;
    sleep(Duration::from_millis(1800)).await;
    led.apply_once();
    assert_eq!(read_brightness(&root, "green"), "0");
    let _ = std::fs::remove_dir_all(&root);
}

/// C-合法对照：LED 空闲窗口、Offline/Ready 反复切换与活动标记节流不产生重复 sysfs 写入。
#[tokio::test]
async fn hr_opt_03c_idle_window_reconnect_cycles_and_no_redundant_led_writes() {
    let root = make_fake_led_root("cycles");
    let led = LedController::new(&root, true);
    led.set_mode(LedMode::Ready);
    led.apply_once();
    assert_eq!(read_brightness(&root, "blue"), "1");
    assert_eq!(read_brightness(&root, "green"), "0");

    led.mark_activity();
    led.apply_once();
    assert_eq!(read_brightness(&root, "green"), "1");
    let green_path = root.join(fake_led_name("green")).join("brightness");
    let before = std::fs::metadata(&green_path).unwrap().modified().unwrap();
    for _ in 0..200 {
        led.mark_activity();
    }
    led.apply_once();
    assert_eq!(read_brightness(&root, "green"), "1");
    let after = std::fs::metadata(&green_path).unwrap().modified().unwrap();
    assert_eq!(
        before, after,
        "already-lit green LED must not be rewritten per activity update"
    );

    for _ in 0..3 {
        led.set_mode(LedMode::Offline);
        led.apply_once();
        assert_eq!(read_brightness(&root, "red"), "1");
        assert_eq!(read_brightness(&root, "blue"), "0");
        assert_eq!(read_brightness(&root, "green"), "0");

        led.set_mode(LedMode::Ready);
        led.apply_once();
        assert_eq!(read_brightness(&root, "red"), "0");
        assert_eq!(read_brightness(&root, "blue"), "1");

        led.mark_activity();
        led.apply_once();
        assert_eq!(read_brightness(&root, "green"), "1");
    }

    sleep(Duration::from_millis(1800)).await;
    led.apply_once();
    assert_eq!(
        read_brightness(&root, "green"),
        "0",
        "inactivity window must expire without new traffic"
    );
    let _ = std::fs::remove_dir_all(&root);
}
