use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{timeout, Instant as TokioInstant};

use crate::protocol::{OpenTarget, TargetAddr};

#[derive(Debug, Clone)]
pub enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_s, prefix_s) = s
            .split_once('/')
            .ok_or_else(|| format!("CIDR 格式错误（缺少 /）: {s}"))?;
        let ip: IpAddr = addr_s
            .parse()
            .map_err(|_| format!("CIDR IP 地址非法: {addr_s}"))?;
        let prefix: u8 = prefix_s
            .parse()
            .map_err(|_| format!("CIDR 前缀长度非法: {prefix_s}"))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 前缀长度超出 0..=32: {prefix}"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 前缀长度超出 0..=128: {prefix}"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == *network,
            // 处理 IPv4-mapped IPv6
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    (u32::from(mapped) & mask) == *network
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OutboundPolicy {
    /// 显式私网放行例外（默认为空，绝不默认开启）。
    allow_exceptions: Vec<Cidr>,
    /// 目标域名白名单（空 = 不启用）。
    allow_domains: DomainAllowlist,
    dns_timeout: Duration,
    connect_timeout: Duration,
    dns_limiter: Arc<Semaphore>,
}

/// 目标域名白名单。条目与目标均规范化为小写 ASCII 并去掉一个尾随点。
#[derive(Debug, Clone, Default)]
pub struct DomainAllowlist {
    entries: Vec<String>,
}

impl DomainAllowlist {
    /// 严格解析并校验条目：空字符串、通配符 `*`、空白/非法字符、
    /// 空标签或过长标签都会返回错误，绝不静默忽略。
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        let mut normalized = Vec::with_capacity(entries.len());
        for raw in entries {
            normalized.push(validate_domain_entry(raw)?);
        }
        normalized.sort();
        normalized.dedup();
        Ok(Self {
            entries: normalized,
        })
    }

    pub fn is_enabled(&self) -> bool {
        !self.entries.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 白名单为空时全部放行；启用时 IP 字面量一律拒绝。
    pub fn allows(&self, host: &str) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        if host.parse::<IpAddr>().is_ok() {
            return false;
        }
        let Some(target) = normalize_target_domain(host) else {
            return false;
        };
        self.entries.iter().any(|entry| {
            target == *entry
                || (target.len() > entry.len()
                    && target.ends_with(entry.as_str())
                    && target.as_bytes()[target.len() - entry.len() - 1] == b'.')
        })
    }
}

fn validate_domain_entry(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("allow_domains 条目不能为空字符串".into());
    }
    if raw.contains('*') {
        return Err(format!("allow_domains 条目不允许通配符 *: {raw:?}"));
    }
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("allow_domains 条目不允许包含空白字符: {raw:?}"));
    }
    if !raw.is_ascii() {
        return Err(format!("allow_domains 条目仅支持 ASCII 域名: {raw:?}"));
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    // IP 形态条目（IPv4/IPv6 字面量）在启用白名单后永远匹配不到任何目标
    // （allows 对 IP 字面量目标一律拒绝），属于静默失效的放行规则，启动即报错。
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err(format!("allow_domains 条目不能是 IP 字面量: {raw:?}"));
    }
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("allow_domains 条目长度非法: {raw:?}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    // 单标签条目（如 "com"）等于放行整个顶级域，会把白名单架空；至少要求两个标签。
    if !lower.contains('.') && lower != "localhost" {
        return Err(format!(
            "allow_domains 条目至少需要两个标签（不接受顶级域/单标签）: {raw:?}"
        ));
    }
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("allow_domains 条目标签非法: {raw:?}"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(format!("allow_domains 条目包含非法字符: {raw:?}"));
        }
    }
    Ok(lower)
}

fn normalize_target_domain(host: &str) -> Option<String> {
    if host.is_empty() || !host.is_ascii() {
        return None;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// DNS 解析结果数量上限，防止恶意 DNS 响应造成大量连接尝试或内存占用。
pub const MAX_RESOLVED_ADDRS: usize = 16;

#[derive(Debug, Clone)]
pub enum PolicyError {
    Denied(String),
    DnsBusy,
    DnsTimeout,
    DnsFailed(String),
    ConnectTimeout,
    /// 连接被对端明确拒绝（ConnectionRefused）或其它兼容的通用失败。
    ConnectFailed(String),
    NetworkUnreachable(String),
    HostUnreachable(String),
    /// 其它无法归类为拒绝/不可达的连接错误。
    ConnectGeneral(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(m) => write!(f, "出站策略拒绝目标: {m}"),
            Self::DnsBusy => write!(f, "DNS 解析队列已满"),
            Self::DnsTimeout => write!(f, "DNS 解析超时"),
            Self::DnsFailed(m) => write!(f, "DNS 解析失败: {m}"),
            Self::ConnectTimeout => write!(f, "目标 TCP 连接超时"),
            Self::ConnectFailed(m) => write!(f, "目标 TCP 连接失败: {m}"),
            Self::NetworkUnreachable(m) => write!(f, "目标网络不可达: {m}"),
            Self::HostUnreachable(m) => write!(f, "目标主机不可达: {m}"),
            Self::ConnectGeneral(m) => write!(f, "目标 TCP 连接失败: {m}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl OutboundPolicy {
    pub fn new(
        allow_private_cidrs: &[String],
        dns_timeout: Duration,
        connect_timeout: Duration,
        max_dns_jobs: usize,
    ) -> Result<Self, String> {
        let mut allow_exceptions = Vec::with_capacity(allow_private_cidrs.len());
        for c in allow_private_cidrs {
            allow_exceptions.push(Cidr::parse(c)?);
        }
        Ok(Self {
            allow_exceptions,
            allow_domains: DomainAllowlist::default(),
            dns_timeout,
            connect_timeout,
            dns_limiter: Arc::new(Semaphore::new(max_dns_jobs.max(1))),
        })
    }

    /// 配置域名白名单（空数组保持既有行为）。
    pub fn with_allow_domains(mut self, allow_domains: &[String]) -> Result<Self, String> {
        self.allow_domains = DomainAllowlist::parse(allow_domains)?;
        Ok(self)
    }

    /// 在 DNS 解析之前按目标域名执行白名单判定。
    /// 白名单启用时，任何 IPv4/IPv6 字面量目标（包括以域名字段携带的 IP）一律拒绝。
    pub fn check_target_allowed(&self, target: &OpenTarget) -> Result<(), PolicyError> {
        if !self.allow_domains.is_enabled() {
            return Ok(());
        }
        match &target.addr {
            TargetAddr::Ipv4(_) | TargetAddr::Ipv6(_) => Err(PolicyError::Denied(
                "域名白名单已启用，拒绝 IP 字面量目标".into(),
            )),
            TargetAddr::Domain(host) => {
                if self.allow_domains.allows(host) {
                    Ok(())
                } else {
                    Err(PolicyError::Denied(format!("目标域名不在白名单内: {host}")))
                }
            }
        }
    }

    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        // 先检查显式窄范围例外（默认为空）
        if self.allow_exceptions.iter().any(|c| c.contains(ip)) {
            return true;
        }
        is_public_global_ip(ip)
    }

    /// 校验 DNS 解析得到的全部结果：非空、数量有界，且每个地址都必须符合出站策略。
    /// 只要混入任何一个受禁/私网地址，就拒绝整个请求，避免“只校验首个地址”绕过。
    pub fn validate_resolved_addrs(&self, addrs: &[SocketAddr]) -> Result<(), PolicyError> {
        if addrs.is_empty() {
            return Err(PolicyError::DnsFailed("无可用 DNS 解析结果".into()));
        }
        if addrs.len() > MAX_RESOLVED_ADDRS {
            return Err(PolicyError::DnsFailed(format!(
                "DNS 解析结果数量超过上限 {MAX_RESOLVED_ADDRS}"
            )));
        }
        for addr in addrs {
            if !self.is_ip_allowed(addr.ip()) {
                return Err(PolicyError::Denied(
                    "DNS 解析结果包含非公网或受禁地址，已拒绝".into(),
                ));
            }
        }
        Ok(())
    }

    /// 家庭端解析目标（如有域名仅在家庭端解析），严格校验证明所有结果符合出站策略，
    /// 并且只连接已校验通过的 SocketAddr（IP 字面量），防止 DNS 重绑定 / TOCTOU。
    pub async fn resolve_and_connect(
        &self,
        target: &OpenTarget,
    ) -> Result<(TcpStream, SocketAddr), PolicyError> {
        // 白名单必须在任何 DNS 查询之前执行。
        self.check_target_allowed(target)?;
        let approved_addrs: Vec<SocketAddr> = match &target.addr {
            TargetAddr::Ipv4(v4) => {
                let ip = IpAddr::V4(*v4);
                if !self.is_ip_allowed(ip) {
                    return Err(PolicyError::Denied(
                        "目标 IPv4 地址不在公网放行范围内".into(),
                    ));
                }
                vec![SocketAddr::new(ip, target.port)]
            }
            TargetAddr::Ipv6(v6) => {
                let ip = IpAddr::V6(*v6);
                if !self.is_ip_allowed(ip) {
                    return Err(PolicyError::Denied(
                        "目标 IPv6 地址不在公网放行范围内".into(),
                    ));
                }
                vec![SocketAddr::new(ip, target.port)]
            }
            TargetAddr::Domain(host) => {
                let _permit = self
                    .dns_limiter
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| PolicyError::DnsBusy)?;
                let lookup_target = (host.as_str(), target.port);
                let resolved = timeout(self.dns_timeout, tokio::net::lookup_host(lookup_target))
                    .await
                    .map_err(|_| PolicyError::DnsTimeout)?
                    .map_err(|e| PolicyError::DnsFailed(e.to_string()))?;
                let mut addrs: Vec<SocketAddr> = Vec::with_capacity(4);
                for addr in resolved {
                    if addrs.len() >= MAX_RESOLVED_ADDRS {
                        return Err(PolicyError::DnsFailed(format!(
                            "DNS 解析结果数量超过上限 {MAX_RESOLVED_ADDRS}"
                        )));
                    }
                    addrs.push(addr);
                }
                // 防 DNS 重绑定：逐个校验全部结果，之后只连接这些已绑定的 SocketAddr。
                self.validate_resolved_addrs(&addrs)?;
                addrs
            }
        };

        let mut last_err = None;
        let connect_deadline = TokioInstant::now() + self.connect_timeout;
        for addr in approved_addrs {
            let remaining = connect_deadline.saturating_duration_since(TokioInstant::now());
            if remaining.is_zero() {
                last_err = Some(PolicyError::ConnectTimeout);
                break;
            }
            match timeout(remaining, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    let bound = stream.local_addr().unwrap_or(addr);
                    return Ok((stream, bound));
                }
                Ok(Err(e)) => {
                    let msg = e.to_string();
                    last_err = Some(match e.kind() {
                        std::io::ErrorKind::ConnectionRefused => PolicyError::ConnectFailed(msg),
                        std::io::ErrorKind::NetworkUnreachable => {
                            PolicyError::NetworkUnreachable(msg)
                        }
                        std::io::ErrorKind::HostUnreachable => PolicyError::HostUnreachable(msg),
                        std::io::ErrorKind::TimedOut => PolicyError::ConnectTimeout,
                        _ => PolicyError::ConnectGeneral(msg),
                    });
                }
                Err(_) => {
                    last_err = Some(PolicyError::ConnectTimeout);
                    break;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| PolicyError::ConnectFailed("无可用连接地址".into())))
    }
}

/// 严格判断 IP 是否为普通公网全局单播地址。
/// 拒绝回环、私网、链路本地、未指定、组播、保留、CGNAT、文档网段、基准网段、云元数据与 IPv4-mapped IPv6 等价地址。
pub fn is_public_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            // 先处理 IPv4-mapped IPv6 (::ffff:0:0/96)
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            is_public_ipv6(v6)
        }
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if o[0] == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918)
    if o[0] == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / Alibaba metadata 100.100.100.200)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure metadata 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918)
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 192.0.2.0/24 (TEST-NET-1)
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return false;
    }
    // 192.88.99.0/24 (deprecated 6to4 relay anycast)
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918)
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast)
    if o[0] >= 224 {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    let segs = v6.segments();
    // fc00::/7 (Unique Local Address)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 (Link-Local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // fec0::/10 (Deprecated Site-Local)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // 2001:db8::/32 (Documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 2001::/32 (Teredo) - 避免绕过
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    // 2001:2::/48 (Benchmarking)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0 {
        return false;
    }
    // 2001:10::/28 (ORCHID) 与 2001:20::/28 (ORCHIDv2)
    if segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020) {
        return false;
    }
    // 2002::/16 (6to4，可内嵌 IPv4 地址，避免绕过私网策略)
    if segs[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 (Documentation, RFC 9637)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0 {
        return false;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        return false;
    }
    // ::/96 (deprecated IPv4-compatible IPv6)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // fd00:ec2::254 (AWS IPv6 metadata, covered by ULA above too)
    // 2000::/3 为全球单播范围，其余非全球单播地址拒绝
    (segs[0] & 0xe000) == 0x2000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_private_and_mapped_addresses() {
        assert!(!is_public_global_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_global_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_global_ip("172.16.5.4".parse().unwrap()));
        assert!(!is_public_global_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_global_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_global_ip("100.100.100.200".parse().unwrap()));
        assert!(!is_public_global_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_public_global_ip("224.0.0.1".parse().unwrap()));
        assert!(!is_public_global_ip("::1".parse().unwrap()));
        assert!(!is_public_global_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_global_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_global_ip("fd00:ec2::254".parse().unwrap()));
        // IPv4-mapped IPv6
        assert!(!is_public_global_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_public_global_ip("::ffff:192.168.1.1".parse().unwrap()));
        assert!(!is_public_global_ip(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
    }

    #[test]
    fn allows_public_addresses() {
        assert!(is_public_global_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_global_ip("8.8.8.8".parse().unwrap()));
        assert!(is_public_global_ip("223.5.5.5".parse().unwrap()));
        assert!(is_public_global_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn explicit_cidr_exception_works() {
        let policy = OutboundPolicy::new(
            &["127.0.0.1/32".into()],
            Duration::from_secs(2),
            Duration::from_secs(2),
            4,
        )
        .unwrap();
        assert!(policy.is_ip_allowed("127.0.0.1".parse().unwrap()));
        assert!(!policy.is_ip_allowed("127.0.0.2".parse().unwrap()));
        assert!(!policy.is_ip_allowed("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn domain_allowlist_matching_rules() {
        let list = DomainAllowlist::parse(&["Example.COM".into()]).unwrap();
        assert!(list.allows("example.com"));
        assert!(list.allows("EXAMPLE.COM"));
        assert!(list.allows("example.com."));
        assert!(list.allows("www.example.com"));
        assert!(list.allows("A.B.Example.com."));
        assert!(!list.allows("evil-example.com"));
        assert!(!list.allows("example.com.evil.com"));
        assert!(!list.allows("example.com.."));
        assert!(!list.allows("notexample.com"));
        // IP 字面量无论以何种形式出现都拒绝。
        assert!(!list.allows("127.0.0.1"));
        assert!(!list.allows("::1"));
    }

    #[test]
    fn allowlist_rejects_ip_literal_and_single_label_entries() {
        // IP 形态条目：永不生效的放行规则。
        for ip_literal in [
            "127.0.0.1",
            "1.2.3.4",
            "192.168.1.5.",
            "::1",
            "2606:4700:4700::1111",
        ] {
            assert!(
                DomainAllowlist::parse(&[ip_literal.to_string()]).is_err(),
                "expected IP literal entry to be rejected: {ip_literal:?}"
            );
        }
        // 单标签条目：等于放行整个顶级域。
        for single in ["com", "cn", "COM."] {
            assert!(
                DomainAllowlist::parse(&[single.to_string()]).is_err(),
                "expected single-label entry to be rejected: {single:?}"
            );
        }
        // localhost 是唯一单标签例外（只匹配自身与 *.localhost）。
        assert!(DomainAllowlist::parse(&["localhost".into()]).is_ok());
        // 合法对照：多标签域名仍被接受，且匹配语义不变。
        let list =
            DomainAllowlist::parse(&["Example.COM".into(), "a-b.example.org.".into()]).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.allows("example.com"));
        assert!(list.allows("a-b.example.org"));
        assert!(list.allows("x.a-b.example.org"));
        assert!(!list.allows("sub.example.org"));
        assert!(!list.allows("example.org"));
        assert!(!list.allows("notexample.com"));
        assert!(!list.allows("127.0.0.1"));
    }

    #[test]
    fn empty_allowlist_allows_all_and_rejects_nothing() {
        let list = DomainAllowlist::parse(&[]).unwrap();
        assert!(!list.is_enabled());
        assert!(list.allows("anything.example"));
        assert!(list.allows("1.2.3.4"));
        let policy = OutboundPolicy::new(&[], Duration::from_secs(2), Duration::from_secs(2), 4)
            .unwrap()
            .with_allow_domains(&[])
            .unwrap();
        let target = OpenTarget {
            addr: TargetAddr::Ipv4(Ipv4Addr::new(1, 2, 3, 4)),
            port: 80,
        };
        assert!(policy.check_target_allowed(&target).is_ok());
    }

    #[test]
    fn enabled_allowlist_rejects_ip_literals_and_other_domains() {
        let policy = OutboundPolicy::new(&[], Duration::from_secs(2), Duration::from_secs(2), 4)
            .unwrap()
            .with_allow_domains(&["example.com".into()])
            .unwrap();
        assert!(policy
            .check_target_allowed(&OpenTarget {
                addr: TargetAddr::Domain("sub.example.com".into()),
                port: 443,
            })
            .is_ok());
        for target in [
            OpenTarget {
                addr: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 80,
            },
            OpenTarget {
                addr: TargetAddr::Ipv6("2606:4700:4700::1111".parse().unwrap()),
                port: 443,
            },
            OpenTarget {
                addr: TargetAddr::Domain("127.0.0.1".into()),
                port: 80,
            },
            OpenTarget {
                addr: TargetAddr::Domain("evil-example.com".into()),
                port: 80,
            },
            OpenTarget {
                addr: TargetAddr::Domain("example.com.evil.com".into()),
                port: 80,
            },
            OpenTarget {
                addr: TargetAddr::Domain("other.org".into()),
                port: 80,
            },
        ] {
            assert!(matches!(
                policy.check_target_allowed(&target),
                Err(PolicyError::Denied(_))
            ));
        }
    }

    #[test]
    fn invalid_allowlist_entries_are_rejected() {
        for bad in [
            "",
            "*.example.com",
            "exa mple.com",
            " example.com",
            "example.com ",
            ".example.com",
            "example..com",
            "example.com..",
            "exa_mple.com",
            "http://example.com",
            "-example.com",
            "example-.com",
            "例子.com",
        ] {
            assert!(
                DomainAllowlist::parse(&[bad.to_string()]).is_err(),
                "expected invalid allow_domains entry: {bad:?}"
            );
        }
    }
}
