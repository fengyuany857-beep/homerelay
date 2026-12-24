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
/// 限速配置的显式上限，拒绝明显异常/溢出的值（0 始终表示禁用）。
pub const MAX_NEW_CONNECTIONS_PER_MINUTE_LIMIT: u64 = 1_000_000_000;
pub const MAX_BYTES_PER_SECOND_LIMIT: u64 = 1_000_000_000_000;
/// 各类超时/心跳参数的显式上限（秒）。过大的值会让会话循环里的
/// `Instant + Duration` 加法溢出（release 下 panic=abort），或让看门狗窗口形同虚设。
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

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
    /// 目标域名白名单；空数组 = 不启用（保持既有行为）。
    #[serde(default)]
    pub allow_domains: Vec<String>,
    /// 新业务连接速率上限（每分钟，0 = 不限）。
    #[serde(default)]
    pub max_new_connections_per_minute: u64,
    /// 双向合计字节速率上限（每秒，0 = 不限）。
    #[serde(default)]
    pub max_bytes_per_second: u64,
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
        if !in_timeout_range(self.socks5_timeout_secs) {
            return Err(ConfigError::Invalid(format!(
                "socks5_timeout_secs 须在 1..={MAX_TIMEOUT_SECS}"
            )));
        }
        if !in_timeout_range(self.stream_open_timeout_secs) {
            return Err(ConfigError::Invalid(format!(
                "stream_open_timeout_secs 须在 1..={MAX_TIMEOUT_SECS}"
            )));
        }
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
        if !in_timeout_range(self.dns_timeout_secs) {
            return Err(ConfigError::Invalid(format!(
                "dns_timeout_secs 须在 1..={MAX_TIMEOUT_SECS}"
            )));
        }
        if !in_timeout_range(self.connect_timeout_secs) {
            return Err(ConfigError::Invalid(format!(
                "connect_timeout_secs 须在 1..={MAX_TIMEOUT_SECS}"
            )));
        }
        crate::policy::DomainAllowlist::parse(&self.allow_domains).map_err(ConfigError::Invalid)?;
        if self.max_new_connections_per_minute > MAX_NEW_CONNECTIONS_PER_MINUTE_LIMIT {
            return Err(ConfigError::Invalid(format!(
                "max_new_connections_per_minute 超出允许上限 {MAX_NEW_CONNECTIONS_PER_MINUTE_LIMIT}"
            )));
        }
        if self.max_bytes_per_second > MAX_BYTES_PER_SECOND_LIMIT {
            return Err(ConfigError::Invalid(format!(
                "max_bytes_per_second 超出允许上限 {MAX_BYTES_PER_SECOND_LIMIT}"
            )));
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
    for (name, v) in [
        ("heartbeat_interval_secs", heartbeat_interval_secs),
        ("heartbeat_timeout_secs", heartbeat_timeout_secs),
        ("handshake_timeout_secs", handshake_timeout_secs),
    ] {
        if !in_timeout_range(v) {
            return Err(ConfigError::Invalid(format!(
                "{name} 须在 1..={MAX_TIMEOUT_SECS} 秒"
            )));
        }
    }
    Ok(())
}

fn in_timeout_range(v: u64) -> bool {
    (1..=MAX_TIMEOUT_SECS).contains(&v)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_client(extra: &str) -> Result<ClientConfig, String> {
        let raw = format!("server_addr = \"127.0.0.1:7000\"\npsk_file = \"/dev/null\"\n{extra}");
        let cfg: ClientConfig = toml::from_str(&raw).map_err(|e| e.to_string())?;
        cfg.validate().map_err(|e| e.to_string())?;
        Ok(cfg)
    }

    #[test]
    fn client_egress_defaults_are_backward_compatible() {
        let cfg = parse_client("").unwrap();
        assert!(cfg.allow_domains.is_empty());
        assert_eq!(cfg.max_new_connections_per_minute, 0);
        assert_eq!(cfg.max_bytes_per_second, 0);
    }

    #[test]
    fn client_egress_valid_values_parse() {
        let cfg = parse_client(
            "allow_domains = [\"example.com\", \"Sub.Example.org.\"]\nmax_new_connections_per_minute = 60\nmax_bytes_per_second = 1048576\n",
        )
        .unwrap();
        assert_eq!(cfg.allow_domains.len(), 2);
        assert_eq!(cfg.max_new_connections_per_minute, 60);
        assert_eq!(cfg.max_bytes_per_second, 1048576);
    }

    #[test]
    fn client_invalid_allow_domains_rejected() {
        for bad in [
            "\"\"",
            "\"*.example.com\"",
            "\"exa mple.com\"",
            "\"bad_host.com\"",
            "\"http://example.com\"",
        ] {
            let res = parse_client(&format!("allow_domains = [{bad}]\n"));
            assert!(res.is_err(), "expected rejection for {bad}");
        }
    }

    #[test]
    fn timeout_params_out_of_range_rejected() {
        for key in [
            "heartbeat_interval_secs",
            "heartbeat_timeout_secs",
            "handshake_timeout_secs",
            "dns_timeout_secs",
            "connect_timeout_secs",
        ] {
            for v in [0u64, MAX_TIMEOUT_SECS + 1, u64::MAX] {
                assert!(
                    parse_client(&format!("{key} = {v}\n")).is_err(),
                    "expected rejection: {key} = {v}"
                );
            }
        }
        // 上限本身（含多个参数同为上限，liveness = interval + timeout = 2*上限）仍被接受。
        for key in [
            "heartbeat_interval_secs",
            "heartbeat_timeout_secs",
            "handshake_timeout_secs",
            "dns_timeout_secs",
            "connect_timeout_secs",
        ] {
            assert!(parse_client(&format!("{key} = {MAX_TIMEOUT_SECS}\n")).is_ok());
        }
    }

    #[test]
    fn server_timeout_params_out_of_range_rejected() {
        let base = "tunnel_listen = \"127.0.0.1:7000\"\npsk_file = \"/dev/null\"\n";
        for key in [
            "heartbeat_interval_secs",
            "heartbeat_timeout_secs",
            "handshake_timeout_secs",
            "socks5_timeout_secs",
            "stream_open_timeout_secs",
        ] {
            for v in [0u64, MAX_TIMEOUT_SECS + 1] {
                let cfg: ServerConfig = toml::from_str(&format!("{base}{key} = {v}\n")).unwrap();
                assert!(cfg.validate().is_err(), "expected rejection: {key} = {v}");
            }
            let cfg: ServerConfig =
                toml::from_str(&format!("{base}{key} = {MAX_TIMEOUT_SECS}\n")).unwrap();
            assert!(
                cfg.validate().is_ok(),
                "expected acceptance: {key} = {MAX_TIMEOUT_SECS}"
            );
        }
    }

    #[test]
    fn client_invalid_rate_limits_rejected() {
        assert!(parse_client("max_new_connections_per_minute = -1\n").is_err());
        assert!(parse_client("max_bytes_per_second = -5\n").is_err());
        assert!(
            parse_client("max_new_connections_per_minute = 999999999999999999999999\n").is_err()
        );
        assert!(parse_client("max_bytes_per_second = 999999999999999999999999\n").is_err());
        assert!(parse_client(&format!(
            "max_new_connections_per_minute = {}\n",
            MAX_NEW_CONNECTIONS_PER_MINUTE_LIMIT + 1
        ))
        .is_err());
        assert!(parse_client(&format!(
            "max_bytes_per_second = {}\n",
            MAX_BYTES_PER_SECOND_LIMIT + 1
        ))
        .is_err());
    }
}
