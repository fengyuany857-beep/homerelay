use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use homerelay::config::parse_psk_hex;
use homerelay::crypto::{client_handshake, server_handshake, ReplayCache};
use homerelay::io_adapter::NoiseFramedStream;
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
