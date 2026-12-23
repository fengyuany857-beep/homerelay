use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::warn;

const RED_LED: &str = "onecloud:red:alive/brightness";
const BLUE_LED: &str = "onecloud:blue:alive/brightness";
const GREEN_LED: &str = "onecloud:green:alive/brightness";

/// 粗粒度采样间隔（500 ms -> 最多 2 次/秒，绝不按包写 sysfs）。
const SAMPLE_INTERVAL: Duration = Duration::from_millis(500);
/// 最近有流量活动后保持绿灯点亮的窗口。
const ACTIVITY_WINDOW_MS: u64 = 1500;
/// 热路径活动时间戳的最小刷新间隔：在 1500 ms 窗口内留出充足余量，
/// 同时避免高吞吐/小包场景对共享原子计数器的过度争用。
const ACTIVITY_REFRESH_INTERVAL_MS: u64 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LedMode {
    Offline = 0,
    Ready = 1,
}

struct SingleLed {
    path: PathBuf,
    enabled: AtomicBool,
    last_val: AtomicU8, // 255 表示尚未写入
}

impl SingleLed {
    fn new(path: PathBuf, enabled: bool) -> Self {
        Self {
            path,
            enabled: AtomicBool::new(enabled),
            last_val: AtomicU8::new(255),
        }
    }

    fn set(&self, on: bool) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let target: u8 = if on { 1 } else { 0 };
        if self.last_val.load(Ordering::Relaxed) == target {
            return; // 抑制重复写入
        }
        let payload = if on { b"1\n" } else { b"0\n" };
        match std::fs::write(&self.path, payload) {
            Ok(()) => {
                self.last_val.store(target, Ordering::Relaxed);
            }
            Err(e) => {
                // 失败即优雅禁用，避免重试风暴与日志刷屏
                self.enabled.store(false, Ordering::Relaxed);
                warn!(
                    led_path = %self.path.display(),
                    error = %e,
                    "LED 控制已禁用（路径缺失、权限不足或触发器冲突），不影响隧道运行"
                );
            }
        }
    }
}

pub struct LedController {
    red: SingleLed,
    blue: SingleLed,
    green: SingleLed,
    mode: AtomicU8,
    epoch: Instant,
    last_activity_ms: AtomicU64,
    enabled: bool,
}

impl LedController {
    pub fn new(led_root: &Path, enabled: bool) -> Arc<Self> {
        let red_path = led_root.join(RED_LED);
        let blue_path = led_root.join(BLUE_LED);
        let green_path = led_root.join(GREEN_LED);

        let red_ok = enabled && red_path.exists();
        let blue_ok = enabled && blue_path.exists();
        let green_ok = enabled && green_path.exists();

        if enabled && !(red_ok && blue_ok && green_ok) {
            warn!(
                led_root = %led_root.display(),
                red = red_ok,
                blue = blue_ok,
                green = green_ok,
                "部分或全部 WS1608 LED sysfs 路径不存在，缺失的 LED 已自动禁用"
            );
        }

        Arc::new(Self {
            red: SingleLed::new(red_path, red_ok),
            blue: SingleLed::new(blue_path, blue_ok),
            green: SingleLed::new(green_path, green_ok),
            mode: AtomicU8::new(LedMode::Offline as u8),
            epoch: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            enabled: enabled && (red_ok || blue_ok || green_ok),
        })
    }

    pub fn set_mode(&self, mode: LedMode) {
        self.mode.store(mode as u8, Ordering::Relaxed);
    }

    /// 标记有流量活动（轻量、限频，不做任何文件 I/O）。
    ///
    /// 距上次时间戳刷新不足 `ACTIVITY_REFRESH_INTERVAL_MS` 时直接返回，
    /// 因此持续低速流量可在 1500 ms 窗口内稳定保持绿灯，而不会产生逐包原子写。
    pub fn mark_activity(&self) {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let target = now_ms.max(1);
        let mut cur = self.last_activity_ms.load(Ordering::Relaxed);
        loop {
            if cur != 0 && now_ms.saturating_sub(cur) < ACTIVITY_REFRESH_INTERVAL_MS {
                return;
            }
            match self.last_activity_ms.compare_exchange_weak(
                cur,
                target,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// 立即刷新一次 LED 状态（便于测试或状态切换时快速反映）。
    pub fn apply_once(&self) {
        let mode = self.mode.load(Ordering::Relaxed);
        if mode == LedMode::Ready as u8 {
            self.red.set(false);
            self.blue.set(true);
            let now_ms = self.epoch.elapsed().as_millis() as u64;
            let last_ms = self.last_activity_ms.load(Ordering::Relaxed);
            let active = last_ms > 0 && now_ms.saturating_sub(last_ms) <= ACTIVITY_WINDOW_MS;
            self.green.set(active);
        } else {
            self.red.set(true);
            self.blue.set(false);
            self.green.set(false);
        }
    }

    /// 后台粗粒度采样任务。若所有 LED 均不可用则直接返回，不空转。
    pub async fn run(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        if !self.enabled {
            return;
        }
        let mut tick = tokio::time::interval(SAMPLE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    self.apply_once();
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        self.set_mode(LedMode::Offline);
                        self.apply_once();
                        break;
                    }
                }
            }
        }
    }
}
