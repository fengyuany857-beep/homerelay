use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::protocol::{MSG_CTRL_PING, MSG_CTRL_PONG};

/// 重连退避序列：1s, 2s, 5s, 10s, 20s, 上限 30s。
const BACKOFF_SECS: &[u64] = &[1, 2, 5, 10, 20, 30];
/// 只有会话稳定运行超过该时长后才重置退避计数，避免瞬断握手导致高频重连。
pub const STABLE_SESSION_THRESHOLD: Duration = Duration::from_secs(60);

pub struct Backoff {
    step: usize,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

impl Backoff {
    pub fn new() -> Self {
        Self { step: 0 }
    }

    pub fn reset(&mut self) {
        self.step = 0;
    }

    /// 返回带 ±20% 有界随机抖动的下一次重连等待时间。
    pub fn next_delay(&mut self) -> Duration {
        let base_secs = BACKOFF_SECS[self.step.min(BACKOFF_SECS.len() - 1)];
        if self.step + 1 < BACKOFF_SECS.len() {
            self.step += 1;
        }
        let base_ms = base_secs * 1000;
        let jitter_range = base_ms / 5; // 20%
        let mut rbuf = [0u8; 4];
        let r = if getrandom::fill(&mut rbuf).is_ok() {
            u32::from_le_bytes(rbuf) as u64
        } else {
            jitter_range
        };
        let jitter = r % (jitter_range * 2 + 1);
        let delay_ms = (base_ms - jitter_range).saturating_add(jitter);
        Duration::from_millis(delay_ms.min(30_000))
    }
}

pub async fn write_ctrl_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    seq: u64,
) -> std::io::Result<()> {
    let mut pkt = [0u8; 9];
    pkt[0] = kind;
    pkt[1..9].copy_from_slice(&seq.to_be_bytes());
    writer.write_all(&pkt).await?;
    writer.flush().await
}

pub async fn read_ctrl_msg<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<(u8, u64)> {
    let mut pkt = [0u8; 9];
    reader.read_exact(&mut pkt).await?;
    let kind = pkt[0];
    if kind != MSG_CTRL_PING && kind != MSG_CTRL_PONG {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "未知控制帧类型",
        ));
    }
    let mut seq_b = [0u8; 8];
    seq_b.copy_from_slice(&pkt[1..9]);
    Ok((kind, u64::from_be_bytes(seq_b)))
}

/// 带单调时钟期限的控制消息读取：固定读取 9 字节，超时返回 TimedOut。
pub async fn read_ctrl_msg_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: Duration,
) -> std::io::Result<(u8, u64)> {
    match timeout(limit, read_ctrl_msg(reader)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "控制消息读取超时",
        )),
    }
}

/// 带单调时钟期限的控制消息写入，防止对端不读导致会话驱动无限挂起。
pub async fn write_ctrl_msg_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    seq: u64,
    limit: Duration,
) -> std::io::Result<()> {
    match timeout(limit, write_ctrl_msg(writer, kind, seq)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "控制消息写入超时",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_bounded() {
        let mut b = Backoff::new();
        for _ in 0..12 {
            let d = b.next_delay();
            assert!(d <= Duration::from_secs(30));
            assert!(d >= Duration::from_millis(800));
        }
        b.reset();
        let first = b.next_delay();
        assert!(first <= Duration::from_millis(1200));
    }

    #[test]
    fn backoff_progression_jitter_and_reset_are_correct() {
        let mut b = Backoff::new();
        // 基准序列 1s, 2s, 5s, 10s, 20s, 30s，抖动 ±20%，30s 档上限钳制在 30s。
        for &(base_ms, capped) in &[
            (1_000u64, false),
            (2_000, false),
            (5_000, false),
            (10_000, false),
            (20_000, false),
            (30_000, true),
            (30_000, true),
        ] {
            let d = b.next_delay();
            let jitter = base_ms / 5;
            let min = Duration::from_millis(base_ms - jitter);
            let max = if capped {
                Duration::from_millis(30_000)
            } else {
                Duration::from_millis(base_ms + jitter)
            };
            assert!(d >= min && d <= max, "delay={d:?} range={min:?}..={max:?}");
        }
        b.reset();
        let first = b.next_delay();
        assert!(
            first >= Duration::from_millis(800) && first <= Duration::from_millis(1200),
            "reset should restart from 1s step, got {first:?}"
        );
    }

    #[tokio::test]
    async fn malformed_control_frame_rejected_without_allocation_or_panic() {
        let mut data: &[u8] = &[0x99, 0, 0, 0, 0, 0, 0, 0, 1];
        let err = read_ctrl_msg(&mut data).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn partial_or_stalled_control_frame_read_times_out() {
        let (mut a, mut b) = tokio::io::duplex(16);
        b.write_all(&[MSG_CTRL_PING, 0, 0]).await.unwrap();
        // 仅写入 3 字节后停滞，固定 9 字节读取必须被有界期限打断而不是无限等待。
        let err = read_ctrl_msg_timeout(&mut a, Duration::from_millis(30))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn oversized_control_input_is_rejected_after_fixed_frame() {
        // 合法 PING 帧之后再跟超长垃圾数据：读取器只消费固定 9 字节帧，
        // 不会按输入长度分配内存，下一帧遇到非法类型立即拒绝。
        let mut data = Vec::new();
        data.push(MSG_CTRL_PING);
        data.extend_from_slice(&7u64.to_be_bytes());
        data.extend(std::iter::repeat_n(0xAAu8, 4096));
        let mut slice: &[u8] = &data;
        let (kind, seq) = read_ctrl_msg(&mut slice).await.unwrap();
        assert_eq!(kind, MSG_CTRL_PING);
        assert_eq!(seq, 7);
        let err = read_ctrl_msg(&mut slice).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn control_write_timeout_is_bounded() {
        // DuplexStream 容量为 1 字节且无人读取，写入 9 字节控制帧必然阻塞并被期限打断。
        let (mut a, _b) = tokio::io::duplex(1);
        let err = write_ctrl_msg_timeout(&mut a, MSG_CTRL_PING, 1, Duration::from_millis(30))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
}
