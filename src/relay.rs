use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant as TokioInstant, Sleep};

use crate::led::LedController;
use crate::metrics::Metrics;
use crate::ratelimit::TokenBucket;

/// 原子指标批量刷新阈值（64 KiB），减少 ARMv7 多流下的缓存行争用。
pub const STATS_FLUSH_THRESHOLD: u64 = 64 * 1024;
/// 未达字节阈值时的最大发布延迟，保证低速/空闲长连接不会无限期隐藏已计费流量。
pub const STATS_PUBLISH_INTERVAL: Duration = Duration::from_millis(250);

/// 单个方向的本地字节计数：只在写入端实际接受字节后累计，Drop 时兜底提交。
struct DirectionAccounting {
    metrics: Arc<Metrics>,
    led: Option<Arc<LedController>>,
    up: bool,
    pending: u64,
    total: u64,
}

impl DirectionAccounting {
    fn new(metrics: Arc<Metrics>, led: Option<Arc<LedController>>, up: bool) -> Self {
        Self {
            metrics,
            led,
            up,
            pending: 0,
            total: 0,
        }
    }

    fn record(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        self.pending = self.pending.saturating_add(n);
        self.total = self.total.saturating_add(n);
        if let Some(ref l) = self.led {
            // 与 64 KiB 统计阈值完全解耦：任何成功转发的流量都会轻量刷新活动时间戳
            // （LedController 内部限频，sysfs 仅在亮灭状态变化时写入）。
            l.mark_activity();
        }
    }

    fn pending(&self) -> u64 {
        self.pending
    }

    fn total(&self) -> u64 {
        self.total
    }

    /// 把尚未发布的本地字节一次性提交到共享原子计数器；清空 pending 保证绝不重复计数。
    fn publish(&mut self) {
        if self.pending == 0 {
            return;
        }
        let n = self.pending;
        self.pending = 0;
        if self.up {
            self.metrics.add_bytes_up(n);
        } else {
            self.metrics.add_bytes_down(n);
        }
    }
}

impl Drop for DirectionAccounting {
    fn drop(&mut self) {
        // 正常结束、错误返回、任务取消或 Future 被丢弃都经由 Drop 提交已接受字节。
        self.publish();
    }
}

fn next_publish_deadline() -> TokioInstant {
    TokioInstant::now() + STATS_PUBLISH_INTERVAL
}

/// 等待读取结果；期间若本地存在未发布计数且到达时间上限，则先发布再继续等待。
async fn read_with_publish<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    acct: &mut DirectionAccounting,
    timer: &mut Pin<&mut Sleep>,
) -> io::Result<usize> {
    let read_fut = reader.read(buf);
    tokio::pin!(read_fut);
    loop {
        if acct.pending() == 0 {
            return read_fut.await;
        }
        tokio::select! {
            res = read_fut.as_mut() => return res,
            _ = timer.as_mut() => {
                acct.publish();
                timer.as_mut().reset(next_publish_deadline());
            }
        }
    }
}

/// 执行单次 async write；写入阻塞期间仍按时间上限发布已累计的已接受字节。
async fn write_with_publish<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    acct: &mut DirectionAccounting,
    timer: &mut Pin<&mut Sleep>,
) -> io::Result<usize> {
    let write_fut = writer.write(data);
    tokio::pin!(write_fut);
    loop {
        if acct.pending() == 0 {
            return write_fut.await;
        }
        tokio::select! {
            res = write_fut.as_mut() => return res,
            _ = timer.as_mut() => {
                acct.publish();
                timer.as_mut().reset(next_publish_deadline());
            }
        }
    }
}

/// 执行 flush；阻塞期间继续按时间上限发布已接受字节。
async fn flush_with_publish<W: AsyncWrite + Unpin>(
    writer: &mut W,
    acct: &mut DirectionAccounting,
    timer: &mut Pin<&mut Sleep>,
) -> io::Result<()> {
    let flush_fut = writer.flush();
    tokio::pin!(flush_fut);
    loop {
        if acct.pending() == 0 {
            return flush_fut.await;
        }
        tokio::select! {
            res = flush_fut.as_mut() => return res,
            _ = timer.as_mut() => {
                acct.publish();
                timer.as_mut().reset(next_publish_deadline());
            }
        }
    }
}

async fn relay_direction<R, W>(
    mut reader: R,
    mut writer: W,
    buf_size: usize,
    mut acct: DirectionAccounting,
    byte_limiter: Option<Arc<TokenBucket>>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; buf_size];
    let publish_timer = tokio::time::sleep(STATS_PUBLISH_INTERVAL);
    tokio::pin!(publish_timer);
    // 已预付费但尚未成功写入的字节数；仅在单方向内保存，大小不超过一次读缓冲。
    let mut prepaid: usize = 0;

    loop {
        let n = read_with_publish(&mut reader, &mut buf, &mut acct, &mut publish_timer).await?;
        if n == 0 {
            acct.publish();
            publish_timer.as_mut().reset(next_publish_deadline());
            flush_with_publish(&mut writer, &mut acct, &mut publish_timer).await?;
            writer.shutdown().await?;
            break;
        }

        let mut off = 0usize;
        while off < n {
            let remaining = n - off;
            let was_prepaid = prepaid > 0;
            let take = if was_prepaid {
                remaining.min(prepaid)
            } else if let Some(ref limiter) = byte_limiter {
                let cap = limiter.capacity().min(remaining as u64) as usize;
                remaining.min(cap.max(1))
            } else {
                remaining
            };
            if !was_prepaid {
                if let Some(ref limiter) = byte_limiter {
                    limiter.acquire(take as u64).await;
                }
            }
            let m = write_with_publish(
                &mut writer,
                &buf[off..off + take],
                &mut acct,
                &mut publish_timer,
            )
            .await?;
            if m == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "底层写入返回 0 字节",
                ));
            }
            if was_prepaid {
                prepaid -= m;
            } else {
                prepaid += take - m;
            }
            off += m;
            acct.record(m as u64);
            if acct.pending() >= STATS_FLUSH_THRESHOLD {
                acct.publish();
                publish_timer.as_mut().reset(next_publish_deadline());
            }
        }
        flush_with_publish(&mut writer, &mut acct, &mut publish_timer).await?;
    }

    Ok(acct.total())
}

/// 有界双向 TCP 转发器（每方向默认 8 KiB 缓冲），支持正确的 TCP 半关闭传播与确定性取消。
///
/// 语义与约束：
/// - 每块写入后 `flush()`，确保 `NoiseFramedStream` 在底层部分写/背压下驱动完整加密帧；
///   EOF 半关闭前传播 `flush()` / `shutdown()` 错误。
/// - `bytes_up` / `bytes_down` 统计写入端实际接受的明文负载字节（部分写按实际接受字节累计，
///   同一字节只计一次）；达到 64 KiB 阈值、距上次发布超过 `STATS_PUBLISH_INTERVAL`、流结束、
///   出错或 Future 被取消/丢弃时提交，低速率长连接不会无限期隐藏流量。
/// - LED 活动在每次成功转发字节时独立限频刷新，与 64 KiB 统计阈值解耦；空闲 1500 ms 后熄灭。
/// - 任一方向返回错误时立即取消另一方向，避免单向错误拖死整个 relay；正常 EOF 半关闭时
///   另一方向可继续完成响应传输。
///
/// 返回 `(a_to_b_bytes, b_to_a_bytes)`。
pub async fn relay_bidirectional<A, B>(
    a: A,
    b: B,
    buf_size: usize,
    metrics: Arc<Metrics>,
    led: Option<Arc<LedController>>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_bidirectional_limited(a, b, buf_size, metrics, led, None).await
}

/// 与 [`relay_bidirectional`] 相同，但可选共享字节令牌桶（两个方向合计限速）。
/// 令牌在写入下游之前获取；若下游只接受部分写入，已预付费额度保留给后续写入，
/// 不重复扣费。读缓冲仍为固定的 `buf_size`，不引入额外无界队列。
pub async fn relay_bidirectional_limited<A, B>(
    mut a: A,
    mut b: B,
    buf_size: usize,
    metrics: Arc<Metrics>,
    led: Option<Arc<LedController>>,
    byte_limiter: Option<Arc<TokenBucket>>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (ar, aw) = tokio::io::split(&mut a);
    let (br, bw) = tokio::io::split(&mut b);

    let m_up = metrics.clone();
    let l_up = led.clone();
    let lim_up = byte_limiter.clone();
    let a_to_b = relay_direction(
        ar,
        bw,
        buf_size,
        DirectionAccounting::new(m_up, l_up, true),
        lim_up,
    );

    let m_dn = metrics;
    let l_dn = led;
    let b_to_a = relay_direction(
        br,
        aw,
        buf_size,
        DirectionAccounting::new(m_dn, l_dn, false),
        byte_limiter,
    );

    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);
    let mut up: Option<u64> = None;
    let mut dn: Option<u64> = None;
    loop {
        if let (Some(up_bytes), Some(dn_bytes)) = (up, dn) {
            return Ok((up_bytes, dn_bytes));
        }
        tokio::select! {
            res = a_to_b.as_mut(), if up.is_none() => {
                match res {
                    Ok(n) => up = Some(n),
                    Err(e) => return Err(e),
                }
            }
            res = b_to_a.as_mut(), if dn.is_none() => {
                match res {
                    Ok(n) => dn = Some(n),
                    Err(e) => return Err(e),
                }
            }
        }
    }
}
