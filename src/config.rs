use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

pub const DEFAULT_TUNNEL_LISTEN: &str = "0.0.0.0:7000";
pub const DEFAULT_SOCKS5_LISTEN: &str = "127.0.0.1:1080";
pub const DEFAULT_WORKER_THREADS: usize = 2;
pub const DEFAULT_MAX_BUSINESS_STREAMS: usize = 16;
pub const CONTROL_STREAM_RESERVE: usize = 1;
pub const DEFAULT_RELAY_BUFFER_BYTES: usize = 8 * 1024;
/// 17 streams * 256 KiB = 4,456,448 B (~4.25 MiB) minimum required by yamux 0.13.
/// 5 MiB provides headroom above the library minimum while bounding memory.
pub const DEFAULT_YAMUX_RECV_WINDOW_CAP: usize = 5 * 1024 * 1024;
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 15;
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_SOCKS5_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_STREAM_OPEN_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_DNS_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_UNAUTH_CONNS: usize = 8;
pub const DEFAULT_LED_ROOT: &str = "/sys/class/leds";

#[derive(Debug, Clone)]
pub enum ConfigError {
    Io(String),
    Parse(String),
    Invalid(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "配置 I/O 错误: {m}"),
            Self::Parse(m) => write!(f, "配置解析错误: {m}"),
            Self::Invalid(m) => write!(f, "配置校验失败: {m}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5AuthConfig {
    pub username: String,
    pub password_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_tunnel_listen")]
    pub tunnel_listen: SocketAddr,
    #[serde(default = "default_socks5_listen")]
    pub socks5_listen: SocketAddr,
    #[serde(default)]
    pub allow_non_loopback_socks5: bool,
    #[serde(default)]
    pub socks5_auth: Option<Socks5AuthConfig>,
    pub psk_file: PathBuf,
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
    #[serde(default = "default_max_business_streams")]
    pub max_business_streams: usize,
    #[serde(default = "default_relay_buffer_bytes")]
    pub relay_buffer_bytes: usize,
    #[serde(default = "default_yamux_recv_window_cap")]
    pub yamux_recv_window_cap: usize,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_heartbeat_timeout_secs")]
    pub heartbeat_timeout_secs: u64,
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_socks5_timeout_secs")]
    pub socks5_timeout_secs: u64,
    #[serde(default = "default_stream_open_timeout_secs")]
    pub stream_open_timeout_secs: u64,
    #[serde(default = "default_max_unauth_conns")]
    pub max_unauth_conns: usize,
    #[serde(default)]
    pub status_listen: Option<SocketAddr>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// 服务端地址（host:port 或 IP:port），避免写死公网 IP。
    pub server_addr: String,
    pub psk_file: PathBuf,
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
    #[serde(default = "default_max_business_streams")]
    pub max_business_streams: usize,
    #[serde(default = "default_relay_buffer_bytes")]
    pub relay_buffer_bytes: usize,
    #[serde(default = "default_yamux_recv_window_cap")]
    pub yamux_recv_window_cap: usize,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_heartbeat_timeout_secs")]
    pub heartbeat_timeout_secs: u64,
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_dns_timeout_secs")]
    pub dns_timeout_secs: u64,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_max_dns_jobs")]
    pub max_dns_jobs: usize,
    #[serde(default = "default_led_enabled")]
    pub led_enabled: bool,
    #[serde(default = "default_led_root")]
    pub led_root: PathBuf,
    /// 默认关闭；仅在显式配置窄范围 CIDR 时允许访问对应私网目标（例如本地隔离测试）。
    #[serde(default)]
    pub allow_private_cidrs: Vec<String>,
    #[serde(default)]
    pub status_listen: Option<SocketAddr>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_tunnel_listen() -> SocketAddr {
    DEFAULT_TUNNEL_LISTEN.parse().expect("valid default addr")
}
fn default_socks5_listen() -> SocketAddr {
    DEFAULT_SOCKS5_LISTEN.parse().expect("valid default addr")
}
fn default_worker_threads() -> usize {
    DEFAULT_WORKER_THREADS
}
fn default_max_business_streams() -> usize {
    DEFAULT_MAX_BUSINESS_STREAMS
}
fn default_relay_buffer_bytes() -> usize {
    DEFAULT_RELAY_BUFFER_BYTES
}
fn default_yamux_recv_window_cap() -> usize {
    DEFAULT_YAMUX_RECV_WINDOW_CAP
}
fn default_heartbeat_interval_secs() -> u64 {
    DEFAULT_HEARTBEAT_INTERVAL_SECS
}
fn default_heartbeat_timeout_secs() -> u64 {
    DEFAULT_HEARTBEAT_TIMEOUT_SECS
}
fn default_handshake_timeout_secs() -> u64 {
    DEFAULT_HANDSHAKE_TIMEOUT_SECS
}
fn default_socks5_timeout_secs() -> u64 {
    DEFAULT_SOCKS5_TIMEOUT_SECS
}
fn default_stream_open_timeout_secs() -> u64 {
    DEFAULT_STREAM_OPEN_TIMEOUT_SECS
}
fn default_dns_timeout_secs() -> u64 {
    DEFAULT_DNS_TIMEOUT_SECS
}
fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}
fn default_max_unauth_conns() -> usize {
    DEFAULT_MAX_UNAUTH_CONNS
}
fn default_max_dns_jobs() -> usize {
    16
}
fn default_led_enabled() -> bool {
    true
}
fn default_led_root() -> PathBuf {
    PathBuf::from(DEFAULT_LED_ROOT)
}
fn default_log_level() -> String {
    "info".to_string()
}

pub type LoadedServerConfig = (
    ServerConfig,
    Zeroizing<[u8; 32]>,
    Option<(String, Zeroizing<String>)>,
);

pub fn load_server_config(path: &Path) -> Result<LoadedServerConfig, ConfigError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::Io(format!("读取 {}: {e}", path.display())))?;
    let cfg: ServerConfig = toml::from_str(&raw).map_err(|e| ConfigError::Parse(e.to_string()))?;
    cfg.validate()?;
    let psk = load_psk_file(&cfg.psk_file)?;
    let auth = match &cfg.socks5_auth {
        Some(a) => {
            if a.username.trim().is_empty() || a.username.len() > 255 {
                return Err(ConfigError::Invalid(
                    "socks5_auth.username 长度须在 1..=255".into(),
                ));
            }
            let pw = std::fs::read_to_string(&a.password_file)
                .map_err(|e| ConfigError::Io(format!("读取 socks5 password_file 失败: {e}")))?;
            let pw = Zeroizing::new(pw.trim_end_matches(&['\r', '\n'][..]).to_string());
            if pw.len() < 12 || pw.len() > 255 || is_placeholder_secret(&pw) {
                return Err(ConfigError::Invalid(
                    "socks5_auth.password_file 内容过短、过长或为占位符（建议至少 12 字节随机密码）".into(),
                ));
            }
            Some((a.username.clone(), pw))
        }
        None => None,
    };
    Ok((cfg, psk, auth))
}

pub fn load_client_config(path: &Path) -> Result<(ClientConfig, Zeroizing<[u8; 32]>), ConfigError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::Io(format!("读取 {}: {e}", path.display())))?;
    let cfg: ClientConfig = toml::from_str(&raw).map_err(|e| ConfigError::Parse(e.to_string()))?;
    cfg.validate()?;
    let psk = load_psk_file(&cfg.psk_file)?;
    Ok((cfg, psk))
}

impl ServerConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.socks5_listen.ip().is_loopback() {
            if !self.allow_non_loopback_socks5 {
                return Err(ConfigError::Invalid(
                    "默认拒绝非回环 socks5_listen；如需启用，必须显式设置 allow_non_loopback_socks5 = true 并配置 socks5_auth".into(),
                ));
            }
            if self.socks5_auth.is_none() {
                return Err(ConfigError::Invalid(
                    "启用非回环 socks5_listen 时必须同时配置 socks5_auth 用户名/密码认证".into(),
                ));
            }
        }
        if let Some(status) = self.status_listen {
            if !status.ip().is_loopback() {
                return Err(ConfigError::Invalid(
                    "status_listen 必须绑定到回环地址".into(),
                ));
            }
        }
        validate_common(
            self.worker_threads,
            self.max_business_streams,
            self.relay_buffer_bytes,
            self.yamux_recv_window_cap,
            self.heartbeat_interval_secs,
            self.heartbeat_timeout_secs,
            self.handshake_timeout_secs,
        )?;
        if self.max_unauth_conns == 0 || self.max_unauth_conns > 64 {
            return Err(ConfigError::Invalid("max_unauth_conns 须在 1..=64".into()));
        }
        Ok(())
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat_interval_secs)
    }
    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_secs(self.heartbeat_timeout_secs)
    }
    /// 会话存活判定窗口：至少覆盖一个心跳发送周期 + 对端响应超时，
    /// 避免 heartbeat_interval_secs 大于 heartbeat_timeout_secs 的合法配置误杀健康空闲会话。
    pub fn heartbeat_liveness_timeout(&self) -> Duration {
        self.heartbeat_interval()
            .saturating_add(self.heartbeat_timeout())
    }
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }
    pub fn socks5_timeout(&self) -> Duration {
        Duration::from_secs(self.socks5_timeout_secs)
    }
    pub fn stream_open_timeout(&self) -> Duration {
        Duration::from_secs(self.stream_open_timeout_secs)
    }
    pub fn total_yamux_streams(&self) -> usize {
        self.max_business_streams + CONTROL_STREAM_RESERVE
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server_addr.trim().is_empty()
            || !self.server_addr.contains(':')
            || self.server_addr.contains("YOUR_SERVER")
            || self.server_addr.contains("example.com")
        {
            return Err(ConfigError::Invalid(
                "server_addr 无效或仍为占位符，请填写实际 host:port".into(),
            ));
        }
        if let Some(status) = self.status_listen {
            if !status.ip().is_loopback() {
                return Err(ConfigError::Invalid(
                    "status_listen 必须绑定到回环地址".into(),
                ));
            }
        }
        if self.max_dns_jobs == 0 || self.max_dns_jobs > 64 {
            return Err(ConfigError::Invalid("max_dns_jobs 须在 1..=64".into()));
        }
        validate_common(
            self.worker_threads,
            self.max_business_streams,
            self.relay_buffer_bytes,
            self.yamux_recv_window_cap,
            self.heartbeat_interval_secs,
            self.heartbeat_timeout_secs,
            self.handshake_timeout_secs,
        )?;
        Ok(())
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat_interval_secs)
    }
    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_secs(self.heartbeat_timeout_secs)
    }
    /// 会话存活判定窗口：至少覆盖一个心跳发送周期 + 对端响应超时。
    pub fn heartbeat_liveness_timeout(&self) -> Duration {
        self.heartbeat_interval()
            .saturating_add(self.heartbeat_timeout())
    }
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }
    /// 业务流/控制流初始头（read_exact）的有界读取期限。
    pub fn stream_header_timeout(&self) -> Duration {
        self.handshake_timeout().min(self.heartbeat_timeout())
    }
    pub fn dns_timeout(&self) -> Duration {
        Duration::from_secs(self.dns_timeout_secs)
    }
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }
    pub fn total_yamux_streams(&self) -> usize {
        self.max_business_streams + CONTROL_STREAM_RESERVE
    }
}

fn validate_common(
    worker_threads: usize,
    max_business_streams: usize,
    relay_buffer_bytes: usize,
    yamux_recv_window_cap: usize,
    heartbeat_interval_secs: u64,
    heartbeat_timeout_secs: u64,
    handshake_timeout_secs: u64,
) -> Result<(), ConfigError> {
    if worker_threads == 0 || worker_threads > 16 {
        return Err(ConfigError::Invalid("worker_threads 须在 1..=16".into()));
    }
    if max_business_streams == 0 || max_business_streams > 128 {
        return Err(ConfigError::Invalid(
            "max_business_streams 须在 1..=128".into(),
        ));
    }
    if !(1024..=65536).contains(&relay_buffer_bytes) {
        return Err(ConfigError::Invalid(
            "relay_buffer_bytes 须在 1024..=65536".into(),
        ));
    }
    let total_streams = max_business_streams + CONTROL_STREAM_RESERVE;
    let yamux_min = 256 * 1024 * total_streams;
    if yamux_recv_window_cap < yamux_min {
        return Err(ConfigError::Invalid(format!(
            "yamux_recv_window_cap ({yamux_recv_window_cap}) 小于 yamux 最小要求 {yamux_min} (256 KiB * {total_streams})"
        )));
    }
    if heartbeat_interval_secs == 0 || heartbeat_timeout_secs == 0 || handshake_timeout_secs == 0 {
        return Err(ConfigError::Invalid("心跳与握手超时必须大于 0".into()));
    }
    Ok(())
}

/// 读取并严格校验 32 字节 PSK 文件（支持 64 位 hex 字符串，允许首尾空白/换行）。
/// 绝不在错误信息中回显密钥内容。
pub fn load_psk_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format_args!("{:o}", mode & 0o777),
                    "PSK 文件权限过宽，建议执行 chmod 600 或 400"
                );
            }
        }
    }
    let content = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(format!("读取 PSK 文件 {} 失败: {e}", path.display())))?,
    );
    parse_psk_hex(content.trim())
}

pub fn parse_psk_hex(s: &str) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    if s.is_empty() || is_placeholder_secret(s) {
        return Err(ConfigError::Invalid("PSK 为空或仍为占位符".into()));
    }
    if s.len() != 64 {
        return Err(ConfigError::Invalid(
            "PSK 必须为 64 个十六进制字符（32 字节）".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        let byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| ConfigError::Invalid("PSK 包含非法十六进制字符".into()))?;
        out[i] = byte;
    }
    // 拒绝全零或全相同字节的退化密钥
    let first = out[0];
    if out.iter().all(|&b| b == first) {
        return Err(ConfigError::Invalid("PSK 熵不足（全部字节相同）".into()));
    }
    Ok(out)
}

fn is_placeholder_secret(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    upper.contains("CHANGEME")
        || upper.contains("REPLACE")
        || upper.contains("PLACEHOLDER")
        || upper.contains("EXAMPLE")
        || upper.contains("TODO")
        || upper.contains("YOUR_PSK")
}

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}
