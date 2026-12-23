use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, warn};

const STATUS_MAX_REQ_BYTES: usize = 1024;
const STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const STATUS_MAX_CONNS: usize = 4;

#[derive(Debug, Clone, Copy)]
struct SessionCore {
    generation: u64,
    state: SessionState,
    last_heartbeat_ok_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionState {
    Disconnected = 0,
    Connecting = 1,
    Authenticating = 2,
    Ready = 3,
    Draining = 4,
    Closed = 5,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "DISCONNECTED",
            Self::Connecting => "CONNECTING",
            Self::Authenticating => "AUTHENTICATING",
            Self::Ready => "READY",
            Self::Draining => "DRAINING",
            Self::Closed => "CLOSED",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connecting,
            2 => Self::Authenticating,
            3 => Self::Ready,
            4 => Self::Draining,
            5 => Self::Closed,
            _ => Self::Disconnected,
        }
    }
}

/// 跨线程安全的运行指标（无锁原子操作，不记录任何密钥或浏览历史）。
/// 计数器语义：
/// - `active_streams`: 当前活跃的业务代理流数（不含控制流）。
/// - `rejected_streams`: 因未就绪、超限、策略拒绝或认证失败被拒绝的累计请求数。
/// - `bytes_up`: 应用/服务端方向（relay 的 a 侧）发往家庭端方向（b 侧）且被目标写入端
///   `AsyncWrite` 实际接受的累计明文负载字节数（不含协议/加密开销；部分写按实际接受字节计，
///   同一字节只统计一次）。
/// - `bytes_down`: 家庭端/目标方向（b 侧）返回应用/服务端方向（a 侧）且被目标写入端实际接受的
///   累计明文负载字节数（口径同 `bytes_up`）。
/// - 字节计数器由 relay 在本地批量累计，达到 64 KiB 阈值、距上次发布超过 250 ms、流正常结束、
///   发生错误或 Future 被取消/丢弃（Drop）时提交到原子计数器，因此低速长连接也不会无限期隐藏
///   已转发流量，取消/错误不会丢失或重复计数。
/// - `last_heartbeat_ok_ms`: 距进程启动最近一次成功心跳的毫秒时间戳（0 表示尚未收到）。
/// - `session_generation`: 当前会话单调递增代数（0 表示从未建立）。
pub struct Metrics {
    start_instant: Instant,
    /// 状态、代数与最近心跳必须成组原子更新，避免旧代数的迟到清理/心跳覆盖新代数。
    core: Mutex<SessionCore>,
    reconnect_attempts: AtomicU64,
    reconnect_successes: AtomicU64,
    active_streams: AtomicUsize,
    rejected_streams: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start_instant: Instant::now(),
            core: Mutex::new(SessionCore {
                generation: 0,
                state: SessionState::Disconnected,
                last_heartbeat_ok_ms: 0,
            }),
            reconnect_attempts: AtomicU64::new(0),
            reconnect_successes: AtomicU64::new(0),
            active_streams: AtomicUsize::new(0),
            rejected_streams: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        })
    }

    fn lock_core(&self) -> MutexGuard<'_, SessionCore> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    pub fn set_state(&self, st: SessionState) {
        self.lock_core().state = st;
    }

    pub fn state(&self) -> SessionState {
        self.lock_core().state
    }

    pub fn set_generation(&self, gen: u64) {
        self.lock_core().generation = gen;
    }

    pub fn generation(&self) -> u64 {
        self.lock_core().generation
    }

    /// 发布新代会话：代数必须严格递增，旧代数或重复代数的迟到发布将被拒绝；
    /// 同时重置心跳时间戳。
    pub fn publish_session(&self, generation: u64, st: SessionState) -> bool {
        let mut core = self.lock_core();
        if generation <= core.generation {
            return false;
        }
        core.generation = generation;
        core.state = st;
        core.last_heartbeat_ok_ms = self.now_ms().max(1);
        true
    }

    /// 仅在当前代数匹配时更新状态，旧代数的迟到清理不会覆盖新代数状态。
    pub fn set_state_if_generation(&self, generation: u64, st: SessionState) -> bool {
        let mut core = self.lock_core();
        if core.generation != generation {
            return false;
        }
        core.state = st;
        true
    }

    /// 仅在当前代数匹配时记录心跳成功，旧代数的迟到心跳不会覆盖新代数时间戳。
    pub fn mark_heartbeat_ok_if_generation(&self, generation: u64) -> bool {
        let mut core = self.lock_core();
        if core.generation != generation {
            return false;
        }
        core.last_heartbeat_ok_ms = self.now_ms().max(1);
        true
    }

    pub fn inc_reconnect_attempts(&self) {
        self.reconnect_attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_reconnect_successes(&self) {
        self.reconnect_successes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_active_streams(&self) -> usize {
        self.active_streams.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn dec_active_streams(&self) -> usize {
        self.active_streams
            .fetch_sub(1, Ordering::AcqRel)
            .saturating_sub(1)
    }

    pub fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    pub fn inc_rejected_streams(&self) {
        self.rejected_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn rejected_streams(&self) -> u64 {
        self.rejected_streams.load(Ordering::Relaxed)
    }

    pub fn add_bytes_up(&self, n: u64) {
        self.bytes_up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bytes_down(&self, n: u64) {
        self.bytes_down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn mark_heartbeat_ok(&self) {
        self.lock_core().last_heartbeat_ok_ms = self.now_ms().max(1);
    }

    pub fn to_status_json(&self) -> String {
        let uptime_secs = self.start_instant.elapsed().as_secs();
        let (state, generation, last_hb) = {
            let core = self.lock_core();
            (core.state, core.generation, core.last_heartbeat_ok_ms)
        };
        let hb_age_json = if last_hb == 0 {
            "null".to_string()
        } else {
            let now_ms = self.now_ms();
            format!("{}", now_ms.saturating_sub(last_hb) / 1000)
        };
        format!(
            "{{\"state\":\"{}\",\"uptime_secs\":{},\"session_generation\":{},\"reconnect_attempts\":{},\"reconnect_successes\":{},\"active_streams\":{},\"rejected_streams\":{},\"bytes_up\":{},\"bytes_down\":{},\"last_heartbeat_age_secs\":{}}}\n",
            state.as_str(),
            uptime_secs,
            generation,
            self.reconnect_attempts.load(Ordering::Relaxed),
            self.reconnect_successes.load(Ordering::Relaxed),
            self.active_streams(),
            self.rejected_streams.load(Ordering::Relaxed),
            self.bytes_up.load(Ordering::Relaxed),
            self.bytes_down.load(Ordering::Relaxed),
            hb_age_json,
        )
    }
}

/// RAII 活跃业务流计数守卫：即使任务因用户取消或会话清理被 abort，也能保证计数回落。
pub struct ActiveStreamGuard {
    metrics: Arc<Metrics>,
}

impl ActiveStreamGuard {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        metrics.inc_active_streams();
        Self { metrics }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.metrics.dec_active_streams();
    }
}

/// 可选的回环 HTTP `GET /status` 端点（默认禁用），限制请求大小、超时与并发。
pub async fn run_status_server(
    listen_addr: SocketAddr,
    metrics: Arc<Metrics>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    if !listen_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "status_listen 仅允许绑定回环地址",
        ));
    }
    let listener = TcpListener::bind(listen_addr).await?;
    let limiter = Arc::new(Semaphore::new(STATUS_MAX_CONNS));
    debug!(addr = %listen_addr, "status HTTP 端点已启动（仅回环 GET /status）");

    loop {
        tokio::select! {
            res = listener.accept() => {
                let (mut sock, _) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "status accept 失败");
                        continue;
                    }
                };
                let permit = match limiter.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = sock.shutdown().await;
                        continue;
                    }
                };
                let m = metrics.clone();
                tokio::spawn(async move {
                    let _p = permit;
                    let _ = timeout(STATUS_TIMEOUT, async {
                        let mut buf = [0u8; STATUS_MAX_REQ_BYTES];
                        let n = sock.read(&mut buf).await?;
                        let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                        if req.starts_with("GET /status ") || req.starts_with("GET /status?") {
                            let body = m.to_status_json();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            sock.write_all(resp.as_bytes()).await?;
                        } else {
                            let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            sock.write_all(resp).await?;
                        }
                        let _ = sock.shutdown().await;
                        Ok::<(), std::io::Error>(())
                    }).await;
                });
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_generation_updates_do_not_overwrite_new_session() {
        let m = Metrics::new();
        assert!(m.publish_session(1, SessionState::Ready));
        assert!(m.mark_heartbeat_ok_if_generation(1));
        assert!(m.publish_session(2, SessionState::Ready));

        // 旧代数与重复代数的发布都必须被拒绝，不能产生双发布。
        assert!(!m.publish_session(1, SessionState::Ready));
        assert!(!m.publish_session(2, SessionState::Disconnected));
        assert!(!m.set_state_if_generation(1, SessionState::Disconnected));
        assert!(!m.mark_heartbeat_ok_if_generation(1));
        assert_eq!(m.generation(), 2);
        assert_eq!(m.state(), SessionState::Ready);

        assert!(m.set_state_if_generation(2, SessionState::Disconnected));
        assert_eq!(m.state(), SessionState::Disconnected);
    }

    #[test]
    fn active_stream_guard_is_balanced_on_drop() {
        let m = Metrics::new();
        {
            let _g1 = ActiveStreamGuard::new(m.clone());
            let _g2 = ActiveStreamGuard::new(m.clone());
            assert_eq!(m.active_streams(), 2);
        }
        assert_eq!(m.active_streams(), 0);
    }
}
