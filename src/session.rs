use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, RwLock, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{sleep_until, timeout, Instant as TokioInstant};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{debug, info, warn};
use yamux::{Config as YamuxConfig, Connection, Mode, Stream as YamuxStream};
use zeroize::Zeroizing;

use crate::config::{ClientConfig, ServerConfig};
use crate::crypto::{client_handshake, server_handshake, ReplayCache};
use crate::heartbeat::{
    read_ctrl_msg_timeout, write_ctrl_msg_timeout, Backoff, STABLE_SESSION_THRESHOLD,
};
use crate::io_adapter::NoiseFramedStream;
use crate::led::{LedController, LedMode};
use crate::metrics::{ActiveStreamGuard, Metrics, SessionState};
use crate::policy::OutboundPolicy;
use crate::protocol::{
    OpenTarget, MSG_CTRL_PING, MSG_CTRL_PONG, MSG_STREAM_KIND_CONTROL, MSG_STREAM_KIND_PROXY,
    YAMUX_SPLIT_SEND_SIZE,
};
use crate::ratelimit::TokenBucket;
use crate::relay::{relay_bidirectional, relay_bidirectional_limited};
use crate::socks5::{
    encode_open_reply, negotiate_connect, read_open_reply, rep_for_policy_error, send_reply,
    REP_GENERAL_FAILURE, REP_HOST_UNREACHABLE, REP_SUCCEEDED,
};

const OPEN_CHANNEL_CAP: usize = 32;
const REJECT_LOG_INTERVAL: Duration = Duration::from_secs(5);

/// 等待 watch 标志变为 true（发送端被丢弃也视为取消），用于确定性取消。
async fn wait_flag_set(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        let set = { *rx.borrow() };
        if set {
            return;
        }
    }
}

/// 可被 shutdown 立即打断的退避等待；返回 true 表示应停止重连。
async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    let deadline = TokioInstant::now() + delay;
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => return false,
            res = shutdown.changed() => {
                if res.is_err() {
                    return true;
                }
                if *shutdown.borrow() {
                    return true;
                }
            }
        }
    }
}

async fn wait_backoff(backoff: &mut Backoff, shutdown: &mut watch::Receiver<bool>) -> bool {
    let delay = backoff.next_delay();
    debug!(delay_ms = delay.as_millis() as u64, "重连退避等待");
    sleep_or_shutdown(delay, shutdown).await
}

#[derive(Clone, Copy, Debug)]
struct ControlSignal {
    seq: u64,
    closed: bool,
}

#[derive(Clone)]
struct ClientStreamCtx {
    policy: Arc<OutboundPolicy>,
    stream_sem: Arc<Semaphore>,
    connect_limiter: Option<Arc<TokenBucket>>,
    byte_limiter: Option<Arc<TokenBucket>>,
    reject_log: Arc<RateLimitedLogger>,
    metrics: Arc<Metrics>,
    led: Arc<LedController>,
    buf_size: usize,
    header_timeout: Duration,
    ctrl_read_timeout: Duration,
    ctrl_write_timeout: Duration,
    generation: u64,
    control_seen: Arc<AtomicBool>,
    ctrl_tx: watch::Sender<ControlSignal>,
}

struct ActiveSession {
    generation: u64,
    open_tx: mpsc::Sender<oneshot::Sender<Result<YamuxStream, ()>>>,
    cancel_tx: watch::Sender<bool>,
}

struct RateLimitedLogger {
    last_ms: AtomicU64,
    epoch: Instant,
    suppressed: AtomicU64,
}

impl RateLimitedLogger {
    fn new() -> Self {
        Self {
            last_ms: AtomicU64::new(0),
            epoch: Instant::now(),
            suppressed: AtomicU64::new(0),
        }
    }

    fn warn_limited(&self, msg: &str) {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let last = self.last_ms.load(Ordering::Relaxed);
        if last == 0 || now_ms.saturating_sub(last) >= REJECT_LOG_INTERVAL.as_millis() as u64 {
            let sup = self.suppressed.swap(0, Ordering::Relaxed);
            self.last_ms.store(now_ms.max(1), Ordering::Relaxed);
            if sup > 0 {
                warn!(suppressed = sup, "{msg}");
            } else {
                warn!("{msg}");
            }
        } else {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn build_yamux_config(total_streams: usize, recv_window_cap: usize) -> YamuxConfig {
    let mut cfg = YamuxConfig::default();
    cfg.set_max_num_streams(total_streams);
    cfg.set_max_connection_receive_window(Some(recv_window_cap));
    cfg.set_split_send_size(YAMUX_SPLIT_SEND_SIZE);
    cfg.set_read_after_close(false);
    cfg
}

/// 服务端主循环：同时监听反向隧道端口与回环 SOCKS5 端口。
pub async fn run_server(
    cfg: ServerConfig,
    psk: Zeroizing<[u8; 32]>,
    socks5_auth: Option<(String, Zeroizing<String>)>,
    metrics: Arc<Metrics>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let tunnel_listener = TcpListener::bind(cfg.tunnel_listen).await?;
    let socks_listener = TcpListener::bind(cfg.socks5_listen).await?;
    info!(
        tunnel = %cfg.tunnel_listen,
        socks5 = %cfg.socks5_listen,
        max_streams = cfg.max_business_streams,
        recv_window = cfg.yamux_recv_window_cap,
        "HomeRelay server 已启动"
    );

    let active: Arc<RwLock<Option<ActiveSession>>> = Arc::new(RwLock::new(None));
    let gen_counter = Arc::new(AtomicU64::new(0));
    let replay_cache = Arc::new(ReplayCache::new(512));
    let unauth_sem = Arc::new(Semaphore::new(cfg.max_unauth_conns));
    let stream_sem = Arc::new(Semaphore::new(cfg.max_business_streams));
    let reject_log = Arc::new(RateLimitedLogger::new());

    let psk = Arc::new(psk);
    let socks5_auth = Arc::new(socks5_auth);
    let mut tunnel_tasks: JoinSet<()> = JoinSet::new();
    let mut socks_tasks: JoinSet<()> = JoinSet::new();

    loop {
        while tunnel_tasks.try_join_next().is_some() {}
        while socks_tasks.try_join_next().is_some() {}
        tokio::select! {
            res = tunnel_listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        reject_log.warn_limited(&format!("隧道 accept 错误: {e}"));
                        continue;
                    }
                };
                let permit = match unauth_sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        metrics.inc_rejected_streams();
                        reject_log.warn_limited("未认证隧道连接达到并发上限，已拒绝");
                        drop(tcp);
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let psk_c = psk.clone();
                let replay_c = replay_cache.clone();
                let active_c = active.clone();
                let gen_c = gen_counter.clone();
                let metrics_c = metrics.clone();
                let log_c = reject_log.clone();
                let cfg_c = cfg.clone();
                let mut shutdown_c = shutdown.clone();

                tunnel_tasks.spawn(async move {
                    let mut tcp = tcp;
                    // 仅在当前没有已发布会话时进入认证态，避免新连接的握手过程覆盖旧 Ready 状态。
                    let pre_gen = metrics_c.generation();
                    if active_c.read().await.is_none() {
                        metrics_c.set_state_if_generation(pre_gen, SessionState::Authenticating);
                    }
                    // shutdown 必须立即打断阻塞中的握手帧读写并释放未认证名额。
                    let hs_res = tokio::select! {
                        biased;
                        _ = wait_flag_set(&mut shutdown_c) => {
                            return;
                        }
                        r = timeout(
                            cfg_c.handshake_timeout(),
                            server_handshake(&mut tcp, &psk_c, &replay_c),
                        ) => r,
                    };
                    // 握手完成或失败立即归还 unauth 名额
                    drop(permit);

                    let transport = match hs_res {
                        Ok(Ok(t)) => t,
                        Ok(Err(e)) => {
                            metrics_c.inc_rejected_streams();
                            log_c.warn_limited(&format!("隧道握手/READY 被拒绝 ({peer}): {e}"));
                            if active_c.read().await.is_none() {
                                metrics_c
                                    .set_state_if_generation(pre_gen, SessionState::Disconnected);
                            }
                            return;
                        }
                        Err(_) => {
                            metrics_c.inc_rejected_streams();
                            log_c.warn_limited(&format!("隧道握手超时 ({peer})"));
                            if active_c.read().await.is_none() {
                                metrics_c
                                    .set_state_if_generation(pre_gen, SessionState::Disconnected);
                            }
                            return;
                        }
                    };

                    // 只有完成认证与 READY/ACK 确认后，才替换旧会话并发布新代数。
                    // 代数在 active 写锁内单调分配，避免并发握手完成顺序颠倒导致旧代数反向覆盖。
                    let framed = NoiseFramedStream::new(tcp, transport);
                    let ycfg = build_yamux_config(
                        cfg_c.total_yamux_streams(),
                        cfg_c.yamux_recv_window_cap,
                    );
                    let conn = Connection::new(framed.compat(), ycfg, Mode::Server);
                    let (open_tx, open_rx) = mpsc::channel(OPEN_CHANNEL_CAP);
                    let (cancel_tx, cancel_rx) = watch::channel(false);

                    let generation = {
                        let mut guard = active_c.write().await;
                        let generation = gen_c.fetch_add(1, Ordering::SeqCst) + 1;
                        if let Some(old) = guard.take() {
                            info!(old_gen = old.generation, new_gen = generation, "新会话已确认 READY，替换旧会话");
                            let _ = old.cancel_tx.send(true);
                        }
                        *guard = Some(ActiveSession {
                            generation,
                            open_tx: open_tx.clone(),
                            cancel_tx: cancel_tx.clone(),
                        });
                        generation
                    };
                    let published = metrics_c.publish_session(generation, SessionState::Ready);
                    info!(generation, peer = %peer, published, "隧道会话已进入 READY 状态");

                    run_server_session_driver(
                        conn,
                        open_rx,
                        open_tx,
                        cancel_rx,
                        cancel_tx,
                        cfg_c.heartbeat_interval(),
                        cfg_c.heartbeat_timeout(),
                        metrics_c.clone(),
                        generation,
                    )
                    .await;

                    // 清理时严格核对代数，防止旧会话覆盖新会话
                    let cleared = {
                        let mut guard = active_c.write().await;
                        if guard.as_ref().map(|s| s.generation) == Some(generation) {
                            *guard = None;
                            true
                        } else {
                            false
                        }
                    };
                    if cleared {
                        metrics_c.set_state_if_generation(generation, SessionState::Disconnected);
                    }
                    info!(generation, "服务端隧道会话已清理关闭");
                });
            }
            res = socks_listener.accept() => {
                let (sock, _) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        reject_log.warn_limited(&format!("SOCKS5 accept 错误: {e}"));
                        continue;
                    }
                };
                let permit = match stream_sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        metrics.inc_rejected_streams();
                        reject_log.warn_limited("业务并发流达到上限，已拒绝新的 SOCKS5 请求");
                        drop(sock);
                        continue;
                    }
                };
                let _ = sock.set_nodelay(true);
                let active_c = active.clone();
                let auth_c = socks5_auth.clone();
                let metrics_c = metrics.clone();
                let cfg_c = cfg.clone();
                let mut shutdown_c = shutdown.clone();

                socks_tasks.spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        _ = wait_flag_set(&mut shutdown_c) => {}
                        _ = handle_socks5_client(sock, active_c, auth_c, metrics_c, &cfg_c) => {}
                    }
                });
            }
            _ = tunnel_tasks.join_next(), if !tunnel_tasks.is_empty() => {}
            _ = socks_tasks.join_next(), if !socks_tasks.is_empty() => {}
            _ = wait_flag_set(&mut shutdown) => {
                info!("收到停止信号，正在关闭服务端会话");
                metrics.set_state(SessionState::Draining);
                if let Some(old) = active.write().await.take() {
                    let _ = old.cancel_tx.send(true);
                }
                metrics.set_state(SessionState::Closed);
                break;
            }
        }
    }

    // 有界等待所有已派生任务响应取消并退出；仍有阻塞任务时强制 abort，确保不泄漏名额/任务。
    let drain_deadline = TokioInstant::now() + Duration::from_millis(1000);
    let _ = tokio::time::timeout_at(drain_deadline, async {
        while tunnel_tasks.join_next().await.is_some() {}
        while socks_tasks.join_next().await.is_some() {}
    })
    .await;
    tunnel_tasks.abort_all();
    socks_tasks.abort_all();
    while tunnel_tasks.try_join_next().is_some() {}
    while socks_tasks.try_join_next().is_some() {}
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_server_session_driver(
    mut conn: Connection<Compat<NoiseFramedStream<TcpStream>>>,
    mut open_rx: mpsc::Receiver<oneshot::Sender<Result<YamuxStream, ()>>>,
    open_tx: mpsc::Sender<oneshot::Sender<Result<YamuxStream, ()>>>,
    mut cancel_rx: watch::Receiver<bool>,
    cancel_tx: watch::Sender<bool>,
    hb_interval: Duration,
    hb_timeout: Duration,
    metrics: Arc<Metrics>,
    generation: u64,
) {
    // 启动专用控制流心跳任务
    let hb_task = {
        let open_tx = open_tx.clone();
        let cancel_tx = cancel_tx.clone();
        let mut cancel_rx = cancel_tx.subscribe();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let open_res = tokio::select! {
                _ = wait_flag_set(&mut cancel_rx) => return,
                r = timeout(hb_timeout, async {
                    let (tx, rx) = oneshot::channel();
                    open_tx.send(tx).await.map_err(|_| std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "会话驱动已结束",
                    ))?;
                    let stream = rx
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "打开流响应通道关闭",
                            )
                        })?
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "打开流被拒绝",
                            )
                        })?;
                    Ok::<YamuxStream, std::io::Error>(stream)
                }) => r,
            };
            let ctrl_stream = match open_res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!(generation, error = %e, "打开控制心跳流失败");
                    let _ = cancel_tx.send(true);
                    return;
                }
                Err(_) => {
                    warn!(generation, "打开控制心跳流失败");
                    let _ = cancel_tx.send(true);
                    return;
                }
            };
            let mut ctrl = ctrl_stream.compat();
            let kind_res = tokio::select! {
                _ = wait_flag_set(&mut cancel_rx) => return,
                r = timeout(hb_timeout, async {
                    ctrl.write_all(&[MSG_STREAM_KIND_CONTROL]).await?;
                    ctrl.flush().await
                }) => r,
            };
            if !matches!(kind_res, Ok(Ok(()))) {
                warn!(generation, "写入控制流类型头失败或超时");
                let _ = cancel_tx.send(true);
                return;
            }
            let mut seq: u64 = 1;
            let mut interval = tokio::time::interval(hb_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = wait_flag_set(&mut cancel_rx) => break,
                    _ = interval.tick() => {
                        let my_seq = seq;
                        seq = seq.wrapping_add(1);
                        let res = tokio::select! {
                            _ = wait_flag_set(&mut cancel_rx) => break,
                            r = timeout(hb_timeout, async {
                                write_ctrl_msg_timeout(&mut ctrl, MSG_CTRL_PING, my_seq, hb_timeout).await?;
                                let (kind, got_seq) =
                                    read_ctrl_msg_timeout(&mut ctrl, hb_timeout).await?;
                                if kind != MSG_CTRL_PONG || got_seq != my_seq {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "心跳响应不匹配",
                                    ));
                                }
                                Ok::<(), std::io::Error>(())
                            }) => r,
                        };
                        match res {
                            Ok(Ok(())) => {
                                metrics.mark_heartbeat_ok_if_generation(generation);
                                debug!(generation, seq = my_seq, "心跳 OK");
                            }
                            _ => {
                                warn!(generation, seq = my_seq, "心跳超时或失败，关闭当前隧道会话");
                                let _ = cancel_tx.send(true);
                                break;
                            }
                        }
                    }
                }
            }
        })
    };

    let mut pending_open: Option<oneshot::Sender<Result<YamuxStream, ()>>> = None;

    loop {
        if *cancel_rx.borrow() {
            break;
        }
        if pending_open.is_none() {
            if let Ok(req) = open_rx.try_recv() {
                pending_open = Some(req);
            }
        }

        let evt = poll_fn(|cx| {
            // 优先推进底层入站帧处理（保证心跳与窗口更新持续响应）
            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    // 服务端不接受客户端主动发起的流，直接丢弃
                    drop(stream);
                    return Poll::Ready(DriverEvent::Continue);
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(DriverEvent::Error(e.to_string())),
                Poll::Ready(None) => return Poll::Ready(DriverEvent::Closed),
                Poll::Pending => {}
            }
            if pending_open.is_some() {
                match conn.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => return Poll::Ready(DriverEvent::Opened(stream)),
                    Poll::Ready(Err(e)) => return Poll::Ready(DriverEvent::Error(e.to_string())),
                    Poll::Pending => {}
                }
            }
            Poll::Pending
        });

        tokio::select! {
            ev = evt => match ev {
                DriverEvent::Continue => {}
                DriverEvent::Opened(stream) => {
                    if let Some(tx) = pending_open.take() {
                        let _ = tx.send(Ok(stream));
                    }
                }
                DriverEvent::Closed => {
                    debug!(generation, "yamux 连接已关闭");
                    break;
                }
                DriverEvent::Error(e) => {
                    warn!(generation, error = %e, "yamux 连接错误");
                    break;
                }
            },
            maybe_req = open_rx.recv(), if pending_open.is_none() => {
                pending_open = maybe_req;
            }
            _ = wait_flag_set(&mut cancel_rx) => break,
        }
    }

    if let Some(tx) = pending_open.take() {
        let _ = tx.send(Err(()));
    }
    let _ = cancel_tx.send(true);
    hb_task.abort();
    let _ = hb_task.await;
}

enum DriverEvent {
    Continue,
    Opened(YamuxStream),
    Closed,
    Error(String),
}

async fn send_socks5_reply_bounded(
    sock: &mut TcpStream,
    rep: u8,
    bound: Option<SocketAddr>,
    limit: Duration,
) -> bool {
    matches!(
        timeout(limit, send_reply(sock, rep, bound)).await,
        Ok(Ok(()))
    )
}

async fn handle_socks5_client(
    mut sock: TcpStream,
    active: Arc<RwLock<Option<ActiveSession>>>,
    auth: Arc<Option<(String, Zeroizing<String>)>>,
    metrics: Arc<Metrics>,
    cfg: &ServerConfig,
) {
    let target = match timeout(
        cfg.socks5_timeout(),
        negotiate_connect(&mut sock, auth.as_ref().as_ref()),
    )
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            metrics.inc_rejected_streams();
            debug!(error = %e, "SOCKS5 协商失败");
            return;
        }
        Err(_) => {
            metrics.inc_rejected_streams();
            debug!("SOCKS5 协商超时");
            return;
        }
    };

    // 绝不回退到云服务器直连出口：无健康客户端时立即返回失败
    let (open_tx, mut sess_cancel_rx) = match active.read().await.as_ref() {
        Some(s) => (s.open_tx.clone(), s.cancel_tx.subscribe()),
        None => {
            metrics.inc_rejected_streams();
            let _ = send_socks5_reply_bounded(
                &mut sock,
                REP_HOST_UNREACHABLE,
                None,
                cfg.socks5_timeout(),
            )
            .await;
            return;
        }
    };
    if *sess_cancel_rx.borrow() {
        metrics.inc_rejected_streams();
        let _ =
            send_socks5_reply_bounded(&mut sock, REP_HOST_UNREACHABLE, None, cfg.socks5_timeout())
                .await;
        return;
    }

    let (tx, rx) = oneshot::channel();
    if open_tx.try_send(tx).is_err() {
        metrics.inc_rejected_streams();
        let _ =
            send_socks5_reply_bounded(&mut sock, REP_GENERAL_FAILURE, None, cfg.socks5_timeout())
                .await;
        return;
    }

    let ystream = tokio::select! {
        biased;
        _ = wait_flag_set(&mut sess_cancel_rx) => {
            metrics.inc_rejected_streams();
            let _ = send_socks5_reply_bounded(
                &mut sock,
                REP_HOST_UNREACHABLE,
                None,
                cfg.socks5_timeout(),
            )
            .await;
            return;
        }
        res = timeout(cfg.stream_open_timeout(), rx) => match res {
            Ok(Ok(Ok(s))) => s,
            _ => {
                metrics.inc_rejected_streams();
                let _ = send_socks5_reply_bounded(
                    &mut sock,
                    REP_HOST_UNREACHABLE,
                    None,
                    cfg.socks5_timeout(),
                )
                .await;
                return;
            }
        }
    };

    let mut tunnel = ystream.compat();
    let encoded = match target.encode() {
        Ok(e) => e,
        Err(_) => {
            metrics.inc_rejected_streams();
            let _ = send_socks5_reply_bounded(
                &mut sock,
                REP_GENERAL_FAILURE,
                None,
                cfg.socks5_timeout(),
            )
            .await;
            return;
        }
    };
    let len_u16 = (encoded.len() - 1) as u16;
    // 格式: [MSG_STREAM_KIND_PROXY(1)][LEN(2 BE)][ATYP+ADDR+PORT]
    let send_res = tokio::select! {
        biased;
        _ = wait_flag_set(&mut sess_cancel_rx) => {
            metrics.inc_rejected_streams();
            let _ = send_socks5_reply_bounded(
                &mut sock,
                REP_HOST_UNREACHABLE,
                None,
                cfg.socks5_timeout(),
            )
            .await;
            return;
        }
        res = timeout(cfg.stream_open_timeout(), async {
            tunnel.write_all(&[MSG_STREAM_KIND_PROXY]).await?;
            tunnel.write_all(&len_u16.to_be_bytes()).await?;
            tunnel.write_all(&encoded[1..]).await?;
            tunnel.flush().await?;
            read_open_reply(&mut tunnel).await
        }) => res,
    };

    let (rep, bound) = match send_res {
        Ok(Ok(v)) => v,
        _ => {
            metrics.inc_rejected_streams();
            let _ = send_socks5_reply_bounded(
                &mut sock,
                REP_HOST_UNREACHABLE,
                None,
                cfg.socks5_timeout(),
            )
            .await;
            return;
        }
    };

    if !send_socks5_reply_bounded(&mut sock, rep, bound, cfg.socks5_timeout()).await
        || rep != REP_SUCCEEDED
    {
        if rep != REP_SUCCEEDED {
            metrics.inc_rejected_streams();
        }
        return;
    }

    let _stream_guard = ActiveStreamGuard::new(metrics.clone());
    tokio::select! {
        biased;
        _ = wait_flag_set(&mut sess_cancel_rx) => {}
        _ = relay_bidirectional(
            sock,
            tunnel,
            cfg.relay_buffer_bytes,
            metrics.clone(),
            None,
        ) => {}
    }
}

/// 客户端重连监督循环：保证同一时刻只有一个重连监督任务运行。
pub async fn run_client(
    cfg: ClientConfig,
    psk: Zeroizing<[u8; 32]>,
    metrics: Arc<Metrics>,
    led: Arc<LedController>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let policy = Arc::new(
        OutboundPolicy::new(
            &cfg.allow_private_cidrs,
            cfg.dns_timeout(),
            cfg.connect_timeout(),
            cfg.max_dns_jobs,
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
        .with_allow_domains(&cfg.allow_domains)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
    );
    let stream_sem = Arc::new(Semaphore::new(cfg.max_business_streams));
    let connect_limiter = (cfg.max_new_connections_per_minute > 0).then(|| {
        Arc::new(TokenBucket::for_connections_per_minute(
            cfg.max_new_connections_per_minute,
            TokioInstant::now(),
        ))
    });
    let byte_limiter = (cfg.max_bytes_per_second > 0).then(|| {
        Arc::new(TokenBucket::for_bytes_per_second(
            cfg.max_bytes_per_second,
            TokioInstant::now(),
        ))
    });
    let reject_log = Arc::new(RateLimitedLogger::new());
    let mut backoff = Backoff::new();
    let mut gen_seq: u64 = 0;
    let header_timeout = cfg.stream_header_timeout();
    let liveness_timeout = cfg.heartbeat_liveness_timeout();
    let ctrl_write_timeout = cfg.heartbeat_timeout();

    loop {
        if *shutdown.borrow() {
            break;
        }
        metrics.set_state(SessionState::Connecting);
        led.set_mode(LedMode::Offline);
        led.apply_once();
        metrics.inc_reconnect_attempts();

        let connect_res = tokio::select! {
            r = timeout(cfg.handshake_timeout(), TcpStream::connect(&cfg.server_addr)) => r,
            _ = wait_flag_set(&mut shutdown) => break,
        };

        let mut tcp = match connect_res {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                s
            }
            _ => {
                let delay = backoff.next_delay();
                warn!(server = %cfg.server_addr, delay_ms = delay.as_millis() as u64, "连接服务端失败，准备退避重连");
                metrics.set_state(SessionState::Disconnected);
                if sleep_or_shutdown(delay, &mut shutdown).await {
                    break;
                }
                continue;
            }
        };

        metrics.set_state(SessionState::Authenticating);
        let hs_res = tokio::select! {
            r = timeout(cfg.handshake_timeout(), client_handshake(&mut tcp, &psk)) => r,
            _ = wait_flag_set(&mut shutdown) => break,
        };
        let transport = match hs_res {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                warn!(error = %e, "客户端 Noise 握手或 READY/ACK 失败");
                metrics.set_state(SessionState::Disconnected);
                if wait_backoff(&mut backoff, &mut shutdown).await {
                    break;
                }
                continue;
            }
            Err(_) => {
                warn!("客户端握手超时");
                metrics.set_state(SessionState::Disconnected);
                if wait_backoff(&mut backoff, &mut shutdown).await {
                    break;
                }
                continue;
            }
        };

        gen_seq += 1;
        let generation = gen_seq;
        let session_start = Instant::now();
        let published = metrics.publish_session(generation, SessionState::Ready);
        if published {
            metrics.inc_reconnect_successes();
        }
        led.set_mode(LedMode::Ready);
        led.apply_once();
        info!(generation, published, server = %cfg.server_addr, "客户端隧道已进入 READY 状态");

        let framed = NoiseFramedStream::new(tcp, transport);
        let ycfg = build_yamux_config(cfg.total_yamux_streams(), cfg.yamux_recv_window_cap);
        let mut conn = Connection::new(framed.compat(), ycfg, Mode::Client);
        let (sess_cancel_tx, mut sess_cancel_rx) = watch::channel(false);
        let (ctrl_tx, mut ctrl_rx) = watch::channel(ControlSignal {
            seq: 0,
            closed: false,
        });
        let control_seen = Arc::new(AtomicBool::new(false));
        let mut stream_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let ctx = ClientStreamCtx {
            policy: policy.clone(),
            stream_sem: stream_sem.clone(),
            connect_limiter: connect_limiter.clone(),
            byte_limiter: byte_limiter.clone(),
            reject_log: reject_log.clone(),
            metrics: metrics.clone(),
            led: led.clone(),
            buf_size: cfg.relay_buffer_bytes,
            header_timeout,
            ctrl_read_timeout: liveness_timeout,
            ctrl_write_timeout,
            generation,
            control_seen,
            ctrl_tx: ctrl_tx.clone(),
        };
        let mut last_ctrl_activity = TokioInstant::now();
        let mut shutdown_hit = false;

        loop {
            stream_tasks.retain(|h| !h.is_finished());
            let deadline = last_ctrl_activity + liveness_timeout;
            let next_stream = poll_fn(|cx| conn.poll_next_inbound(cx));
            tokio::select! {
                biased;
                _ = wait_flag_set(&mut shutdown) => {
                    shutdown_hit = true;
                    break;
                }
                _ = wait_flag_set(&mut sess_cancel_rx) => break,
                res = ctrl_rx.changed() => match res {
                    Ok(()) => {
                        let sig = { *ctrl_rx.borrow() };
                        if sig.closed {
                            warn!(generation, "控制流关闭或畸形，判定会话死亡并重连");
                            break;
                        }
                        debug!(generation, control_seq = sig.seq, "控制流活动刷新看门狗");
                        last_ctrl_activity = TokioInstant::now();
                    }
                    Err(_) => {
                        warn!(generation, "控制流活动通道关闭，判定会话死亡并重连");
                        break;
                    }
                },
                _ = sleep_until(deadline) => {
                    warn!(
                        generation,
                        timeout_ms = liveness_timeout.as_millis() as u64,
                        "客户端心跳看门狗超时，判定会话死亡并重连"
                    );
                    break;
                }
                res = next_stream => match res {
                    Some(Ok(ystream)) => {
                        let ctx_c = ctx.clone();
                        let cancel_c = sess_cancel_tx.subscribe();
                        let handle = tokio::spawn(async move {
                            handle_client_inbound_stream(ystream, ctx_c, cancel_c).await;
                        });
                        stream_tasks.push(handle);
                    }
                    Some(Err(e)) => {
                        warn!(generation, error = %e, "客户端 yamux 会话错误");
                        break;
                    }
                    None => {
                        info!(generation, "客户端 yamux 会话对端关闭");
                        break;
                    }
                },
            }
        }

        // 确定性取消本代全部业务/控制流任务并等待其完全退出，
        // 确保旧代流任务不会在新代会话发布后继续持有准入名额或更新指标。
        let _ = sess_cancel_tx.send(true);
        for h in &stream_tasks {
            h.abort();
        }
        for h in stream_tasks {
            let _ = h.await;
        }
        drop(conn);
        drop(ctx);
        let _ = metrics.set_state_if_generation(generation, SessionState::Disconnected);
        led.set_mode(LedMode::Offline);
        led.apply_once();
        info!(generation, "客户端隧道会话已清理关闭");

        if shutdown_hit || *shutdown.borrow() {
            break;
        }
        // 仅当本次会话稳定运行足够时长后才重置退避
        if session_start.elapsed() >= STABLE_SESSION_THRESHOLD {
            backoff.reset();
        }
        let delay = backoff.next_delay();
        info!(
            generation,
            delay_ms = delay.as_millis() as u64,
            "准备重连服务端"
        );
        if sleep_or_shutdown(delay, &mut shutdown).await {
            break;
        }
    }

    metrics.set_state(SessionState::Closed);
    led.set_mode(LedMode::Offline);
    led.apply_once();
    Ok(())
}

async fn send_client_open_reply(
    stream: &mut Compat<YamuxStream>,
    rep: u8,
    bound: Option<SocketAddr>,
    limit: Duration,
    cancel_rx: &mut watch::Receiver<bool>,
) -> bool {
    let write_fut = async {
        stream.write_all(&encode_open_reply(rep, bound)).await?;
        stream.flush().await
    };
    tokio::select! {
        biased;
        _ = wait_flag_set(cancel_rx) => false,
        res = timeout(limit, write_fut) => matches!(res, Ok(Ok(()))),
    }
}

async fn handle_client_inbound_stream(
    ystream: YamuxStream,
    ctx: ClientStreamCtx,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let mut stream = ystream.compat();
    let mut kind_b = [0u8; 1];
    let kind_res = tokio::select! {
        biased;
        _ = wait_flag_set(&mut cancel_rx) => return,
        res = timeout(ctx.header_timeout, stream.read_exact(&mut kind_b)) => res,
    };
    if !matches!(kind_res, Ok(Ok(_))) {
        debug!(generation = ctx.generation, "读取入站流类型超时或失败");
        return;
    }

    match kind_b[0] {
        MSG_STREAM_KIND_CONTROL => {
            if ctx.control_seen.swap(true, Ordering::AcqRel) {
                warn!(generation = ctx.generation, "忽略重复的控制流");
                return;
            }
            let mut dead = false;
            let mut last_ping_seq: u64 = 0;
            loop {
                let read_res = tokio::select! {
                    biased;
                    _ = wait_flag_set(&mut cancel_rx) => break,
                    res = read_ctrl_msg_timeout(&mut stream, ctx.ctrl_read_timeout) => res,
                };
                let (kind, seq) = match read_res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(generation = ctx.generation, error = %e, "控制流读取超时/畸形/关闭，关闭该会话");
                        dead = true;
                        break;
                    }
                };
                match kind {
                    MSG_CTRL_PING => {
                        // 服务端控制 PING 序号从 1 开始严格递增；重复或回退的旧控制帧视为重放。
                        if seq != last_ping_seq.wrapping_add(1) {
                            warn!(
                                generation = ctx.generation,
                                got_seq = seq,
                                expected = last_ping_seq.wrapping_add(1),
                                "控制帧序号非法或重放，关闭该会话"
                            );
                            dead = true;
                            break;
                        }
                        last_ping_seq = seq;
                        let write_res = tokio::select! {
                            biased;
                            _ = wait_flag_set(&mut cancel_rx) => break,
                            res = write_ctrl_msg_timeout(
                                &mut stream,
                                MSG_CTRL_PONG,
                                seq,
                                ctx.ctrl_write_timeout,
                            ) => res,
                        };
                        if let Err(e) = write_res {
                            warn!(generation = ctx.generation, error = %e, "控制流 PONG 写入失败或超时，关闭该会话");
                            dead = true;
                            break;
                        }
                    }
                    // 客户端从不发送 PING，服务端也不应回送 PONG；出现即视为异常/重放控制帧。
                    MSG_CTRL_PONG => {
                        warn!(
                            generation = ctx.generation,
                            "收到非预期控制 PONG，关闭该会话"
                        );
                        dead = true;
                        break;
                    }
                    _ => {
                        dead = true;
                        break;
                    }
                }
                ctx.metrics.mark_heartbeat_ok_if_generation(ctx.generation);
                let _ = ctx.ctrl_tx.send(ControlSignal { seq, closed: false });
            }
            if dead {
                let _ = ctx.ctrl_tx.send(ControlSignal {
                    seq: 0,
                    closed: true,
                });
            }
        }
        MSG_STREAM_KIND_PROXY => {
            let permit = match ctx.stream_sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    ctx.metrics.inc_rejected_streams();
                    let _ = send_client_open_reply(
                        &mut stream,
                        REP_GENERAL_FAILURE,
                        None,
                        ctx.header_timeout,
                        &mut cancel_rx,
                    )
                    .await;
                    return;
                }
            };
            let _permit = permit;

            if let Some(ref limiter) = ctx.connect_limiter {
                if limiter.try_take_now(1).is_err() {
                    ctx.metrics.inc_rejected_streams();
                    ctx.reject_log.warn_limited(
                        "新业务连接速率超过 max_new_connections_per_minute 限制，已拒绝",
                    );
                    let _ = send_client_open_reply(
                        &mut stream,
                        REP_GENERAL_FAILURE,
                        None,
                        ctx.header_timeout,
                        &mut cancel_rx,
                    )
                    .await;
                    return;
                }
            }

            // 业务流初始头（LEN + ATYP/ADDR/PORT）必须在有界期限内完整到达，
            // 超时立即关闭该 yamux 流并释放准入名额。
            let read_open = tokio::select! {
                biased;
                _ = wait_flag_set(&mut cancel_rx) => return,
                res = timeout(ctx.header_timeout, async {
                    let mut len_b = [0u8; 2];
                    stream.read_exact(&mut len_b).await?;
                    let dlen = u16::from_be_bytes(len_b) as usize;
                    if dlen == 0 || dlen > 260 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "业务流初始头长度非法",
                        ));
                    }
                    let mut dbuf = vec![0u8; dlen];
                    stream.read_exact(&mut dbuf).await?;
                    Ok::<Vec<u8>, std::io::Error>(dbuf)
                }) => res,
            };
            let dbuf = match read_open {
                Ok(Ok(v)) => v,
                Ok(Err(_)) => {
                    ctx.metrics.inc_rejected_streams();
                    debug!(generation = ctx.generation, "业务流初始头读取失败，关闭流");
                    return;
                }
                Err(_) => {
                    ctx.metrics.inc_rejected_streams();
                    warn!(
                        generation = ctx.generation,
                        "业务流初始头读取超时，关闭流并释放名额"
                    );
                    return;
                }
            };
            let target = match OpenTarget::decode_after_kind(&dbuf) {
                Ok(t) => t,
                Err(_) => {
                    ctx.metrics.inc_rejected_streams();
                    let _ = send_client_open_reply(
                        &mut stream,
                        REP_GENERAL_FAILURE,
                        None,
                        ctx.header_timeout,
                        &mut cancel_rx,
                    )
                    .await;
                    return;
                }
            };

            if let Err(e) = ctx.policy.check_target_allowed(&target) {
                ctx.metrics.inc_rejected_streams();
                ctx.reject_log
                    .warn_limited(&format!("出口域名白名单拒绝目标: {e}"));
                let rep = rep_for_policy_error(&e);
                let _ = send_client_open_reply(
                    &mut stream,
                    rep,
                    None,
                    ctx.header_timeout,
                    &mut cancel_rx,
                )
                .await;
                return;
            }

            let (remote, bound) = match tokio::select! {
                biased;
                _ = wait_flag_set(&mut cancel_rx) => return,
                res = ctx.policy.resolve_and_connect(&target) => res,
            } {
                Ok(v) => v,
                Err(e) => {
                    ctx.metrics.inc_rejected_streams();
                    let rep = rep_for_policy_error(&e);
                    let _ = send_client_open_reply(
                        &mut stream,
                        rep,
                        None,
                        ctx.header_timeout,
                        &mut cancel_rx,
                    )
                    .await;
                    return;
                }
            };

            if !send_client_open_reply(
                &mut stream,
                REP_SUCCEEDED,
                Some(bound),
                ctx.header_timeout,
                &mut cancel_rx,
            )
            .await
            {
                return;
            }

            let _stream_guard = ActiveStreamGuard::new(ctx.metrics.clone());
            tokio::select! {
                biased;
                _ = wait_flag_set(&mut cancel_rx) => {}
                _ = relay_bidirectional_limited(
                    stream,
                    remote,
                    ctx.buf_size,
                    ctx.metrics.clone(),
                    Some(ctx.led),
                    ctx.byte_limiter.clone(),
                ) => {}
            }
        }
        _ => {}
    }
}
