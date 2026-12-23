use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// 有界令牌桶：容量与补充速率固定，状态只占常数内存。
///
/// - 使用 `tokio::time::Instant`（单调时钟），不依赖系统墙钟。
/// - 内部 `Mutex` 保证多任务/多线程并发安全。
/// - `tokens` 始终位于 `[0, capacity]`，不会出现负余额或无界队列。
#[derive(Debug)]
pub struct TokenBucket {
    capacity_u64: u64,
    capacity: f64,
    rate_per_second: f64,
    state: Mutex<BucketState>,
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// 创建令牌桶，初始为满桶。调用方须保证 `capacity > 0` 且
    /// `rate_per_second` 为有限正数。
    pub fn new(capacity: u64, rate_per_second: f64, now: Instant) -> Self {
        assert!(capacity > 0, "token bucket capacity must be > 0");
        assert!(
            rate_per_second.is_finite() && rate_per_second > 0.0,
            "token bucket rate must be finite and > 0"
        );
        let capacity_f = capacity as f64;
        Self {
            capacity_u64: capacity,
            capacity: capacity_f,
            rate_per_second,
            state: Mutex::new(BucketState {
                tokens: capacity_f,
                last: now,
            }),
        }
    }

    /// 每分钟最多 `limit` 个令牌的桶（容量 = `limit`，按 `limit / 60` 每秒补充）。
    pub fn for_connections_per_minute(limit: u64, now: Instant) -> Self {
        let capacity = limit.max(1);
        Self::new(capacity, capacity as f64 / 60.0, now)
    }

    /// 每秒最多 `limit` 字节的桶（容量 = `limit`，每秒补充 `limit`）。
    pub fn for_bytes_per_second(limit: u64, now: Instant) -> Self {
        let capacity = limit.max(1);
        Self::new(capacity, capacity as f64, now)
    }

    pub fn capacity(&self) -> u64 {
        self.capacity_u64
    }

    /// 在给定时刻尝试取走 `amount` 个令牌；失败返回距离可用的预计等待时间。
    ///
    /// `amount` 必须不超过桶容量；超过容量时返回一个非零等待且无法成功，
    /// 因此异步路径使用 [`Self::acquire`] 按容量分片。
    pub fn try_take_at(&self, now: Instant, amount: u64) -> Result<(), Duration> {
        if amount == 0 {
            return Ok(());
        }
        if amount > self.capacity_u64 {
            let wait = (amount - self.capacity_u64) as f64 / self.rate_per_second;
            return Err(Duration::from_secs_f64(wait.max(0.0)));
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if now > state.last {
            let elapsed = now.duration_since(state.last);
            let refill = elapsed.as_secs_f64() * self.rate_per_second;
            state.tokens = (state.tokens + refill).min(self.capacity);
            state.last = now;
        }
        let need = amount as f64;
        if state.tokens + 1e-9 >= need {
            state.tokens = (state.tokens - need).max(0.0);
            Ok(())
        } else {
            let deficit = need - state.tokens;
            let wait = deficit / self.rate_per_second;
            Err(Duration::from_secs_f64(wait.max(0.0)))
        }
    }

    /// 以当前单调时间非阻塞尝试取令牌。
    pub fn try_take_now(&self, amount: u64) -> Result<(), Duration> {
        self.try_take_at(Instant::now(), amount)
    }

    /// 异步等待并取走 `amount` 个令牌；按桶容量分片，不忙等、不创建无界队列。
    /// 取消该 Future 会立即放弃等待（已取得的令牌不会归还，但数量有界）。
    pub async fn acquire(&self, mut amount: u64) {
        if self.capacity_u64 == 0 {
            return;
        }
        while amount > 0 {
            let chunk = amount.min(self.capacity_u64);
            loop {
                match self.try_take_at(Instant::now(), chunk) {
                    Ok(()) => break,
                    Err(wait) => {
                        tokio::time::sleep(wait.max(Duration::from_nanos(1))).await;
                    }
                }
            }
            amount -= chunk;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    #[test]
    fn bucket_drains_and_refills_with_injected_clock() {
        let t0 = Instant::now();
        let bucket = TokenBucket::new(10, 5.0, t0);
        // 初始满桶，不依赖真实时间流逝。
        assert!(bucket.try_take_at(t0, 10).is_ok());
        let wait = bucket.try_take_at(t0, 1).unwrap_err();
        assert_eq!(wait, Duration::from_millis(200));

        // 500ms 后补充 2.5 个令牌：可取 2 个，剩余 0.5。
        let t1 = t0 + Duration::from_millis(500);
        assert!(bucket.try_take_at(t1, 2).is_ok());
        let wait = bucket.try_take_at(t1, 1).unwrap_err();
        assert_eq!(wait, Duration::from_millis(100));

        // 长时间空闲后只补到容量上限，不会无限累积。
        let t2 = t1 + Duration::from_secs(3600);
        assert!(bucket.try_take_at(t2, 10).is_ok());
        assert!(bucket.try_take_at(t2, 1).is_err());
    }

    #[test]
    fn connection_bucket_uses_per_minute_refill() {
        let t0 = Instant::now();
        let bucket = TokenBucket::for_connections_per_minute(60, t0);
        for _ in 0..60 {
            assert!(bucket.try_take_at(t0, 1).is_ok());
        }
        let wait = bucket.try_take_at(t0, 1).unwrap_err();
        assert_eq!(wait, Duration::from_secs(1));
        // 恰好经过 1 秒补充 1 个令牌。
        assert!(bucket.try_take_at(t0 + Duration::from_secs(1), 1).is_ok());
        assert!(bucket.try_take_at(t0 + Duration::from_secs(1), 1).is_err());
    }

    #[test]
    fn byte_bucket_reports_fractional_second_wait() {
        let t0 = Instant::now();
        let bucket = TokenBucket::for_bytes_per_second(1024, t0);
        assert!(bucket.try_take_at(t0, 1024).is_ok());
        let wait = bucket.try_take_at(t0, 512).unwrap_err();
        assert_eq!(wait, Duration::from_millis(500));
        assert!(bucket
            .try_take_at(t0 + Duration::from_millis(500), 512)
            .is_ok());
    }

    #[test]
    fn bucket_is_concurrency_safe_at_same_instant() {
        let t0 = Instant::now();
        let bucket = Arc::new(TokenBucket::new(10, 1.0, t0));
        let ok = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let b = bucket.clone();
            let ok = ok.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    if b.try_take_at(t0, 1).is_ok() {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 同一时刻无补充，容量 10 保证恰好成功 10 次。
        assert_eq!(ok.load(Ordering::SeqCst), 10);
    }
}
