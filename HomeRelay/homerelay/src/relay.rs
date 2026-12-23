use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::led::LedController;
use crate::metrics::Metrics;

/// 原子指标与 LED 活动标记的批量刷新阈值（64 KiB），减少 ARMv7 多流下的缓存行争用。
const STATS_FLUSH_THRESHOLD: u64 = 64 * 1024;

/// 有界双向 TCP 转发器（每方向默认 8 KiB 缓冲），支持正确的 TCP 半关闭传播与确定性取消。
///
/// 优化点：
/// - 去掉热路径逐块 `flush()`，避免在 `yamux::Stream -> NoiseFramedStream` 上打断批处理并放大加密帧头开销；
///   仅在 EOF 半关闭前统一 `flush()` 并 `shutdown()`。
/// - 本地累加转发字节数，满 64 KiB 或流结束时再写入共享 `AtomicU64` 与 LED 活动标志。
///
/// 返回 `(a_to_b_bytes, b_to_a_bytes)`。
pub async fn relay_bidirectional<A, B>(
    mut a: A,
    mut b: B,
    buf_size: usize,
    metrics: Arc<Metrics>,
    led: Option<Arc<LedController>>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(&mut a);
    let (mut br, mut bw) = tokio::io::split(&mut b);

    let m_up = metrics.clone();
    let l_up = led.clone();
    let a_to_b = async move {
        let mut buf = vec![0u8; buf_size];
        let mut total = 0u64;
        let mut pending = 0u64;
        let mut marked_first = false;
        loop {
            let n = match ar.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if pending > 0 {
                        m_up.add_bytes_up(pending);
                    }
                    return Err(e);
                }
            };
            if n == 0 {
                if pending > 0 {
                    m_up.add_bytes_up(pending);
                    if let Some(ref l) = l_up {
                        l.mark_activity();
                    }
                }
                let _ = bw.flush().await;
                let _ = bw.shutdown().await;
                break;
            }
            if let Err(e) = bw.write_all(&buf[..n]).await {
                if pending > 0 {
                    m_up.add_bytes_up(pending);
                }
                return Err(e);
            }
            let n_u64 = n as u64;
            total += n_u64;
            pending += n_u64;
            if pending >= STATS_FLUSH_THRESHOLD || !marked_first {
                m_up.add_bytes_up(pending);
                pending = 0;
                marked_first = true;
                if let Some(ref l) = l_up {
                    l.mark_activity();
                }
            }
        }
        Ok::<u64, io::Error>(total)
    };

    let m_dn = metrics;
    let l_dn = led;
    let b_to_a = async move {
        let mut buf = vec![0u8; buf_size];
        let mut total = 0u64;
        let mut pending = 0u64;
        let mut marked_first = false;
        loop {
            let n = match br.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if pending > 0 {
                        m_dn.add_bytes_down(pending);
                    }
                    return Err(e);
                }
            };
            if n == 0 {
                if pending > 0 {
                    m_dn.add_bytes_down(pending);
                    if let Some(ref l) = l_dn {
                        l.mark_activity();
                    }
                }
                let _ = aw.flush().await;
                let _ = aw.shutdown().await;
                break;
            }
            if let Err(e) = aw.write_all(&buf[..n]).await {
                if pending > 0 {
                    m_dn.add_bytes_down(pending);
                }
                return Err(e);
            }
            let n_u64 = n as u64;
            total += n_u64;
            pending += n_u64;
            if pending >= STATS_FLUSH_THRESHOLD || !marked_first {
                m_dn.add_bytes_down(pending);
                pending = 0;
                marked_first = true;
                if let Some(ref l) = l_dn {
                    l.mark_activity();
                }
            }
        }
        Ok::<u64, io::Error>(total)
    };

    let (r1, r2) = tokio::join!(a_to_b, b_to_a);
    let up = r1?;
    let dn = r2?;
    Ok((up, dn))
}
