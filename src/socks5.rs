use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::policy::PolicyError;
use crate::protocol::{OpenTarget, TargetAddr, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_USER_PASS: u8 = 0x02;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug)]
pub enum Socks5Error {
    Io(std::io::Error),
    InvalidProtocol(&'static str),
    AuthFailed,
    UnsupportedCommand(u8),
    UnsupportedAtyp(u8),
}

impl std::fmt::Display for Socks5Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "SOCKS5 I/O 错误: {e}"),
            Self::InvalidProtocol(m) => write!(f, "SOCKS5 协议错误: {m}"),
            Self::AuthFailed => write!(f, "SOCKS5 认证失败"),
            Self::UnsupportedCommand(c) => write!(f, "不支持的 SOCKS5 命令: 0x{c:02x}"),
            Self::UnsupportedAtyp(a) => write!(f, "不支持的 SOCKS5 地址类型: 0x{a:02x}"),
        }
    }
}

impl std::error::Error for Socks5Error {}

impl From<std::io::Error> for Socks5Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len().max(b.len());
    let mut diff: u8 = (a.len() ^ b.len()) as u8;
    for i in 0..len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ba ^ bb;
    }
    diff == 0
}

/// 执行 RFC 1928 握手与可选 RFC 1929 用户名/密码认证，并严格按字段长度读取，
/// 确保与 SOCKS5 请求粘包到达的应用层首字节留在底层流中不被吞掉。
pub async fn negotiate_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: Option<&(String, Zeroizing<String>)>,
) -> Result<OpenTarget, Socks5Error> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION {
        return Err(Socks5Error::InvalidProtocol("非 SOCKS5 版本"));
    }
    let nmethods = hdr[1] as usize;
    if nmethods == 0 {
        return Err(Socks5Error::InvalidProtocol("NMETHODS 为 0"));
    }
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let chosen = match auth {
        Some(_) => {
            if methods.contains(&METHOD_USER_PASS) {
                METHOD_USER_PASS
            } else {
                stream
                    .write_all(&[SOCKS5_VERSION, METHOD_NO_ACCEPTABLE])
                    .await?;
                stream.flush().await?;
                return Err(Socks5Error::AuthFailed);
            }
        }
        None => {
            if methods.contains(&METHOD_NO_AUTH) {
                METHOD_NO_AUTH
            } else {
                stream
                    .write_all(&[SOCKS5_VERSION, METHOD_NO_ACCEPTABLE])
                    .await?;
                stream.flush().await?;
                return Err(Socks5Error::AuthFailed);
            }
        }
    };
    stream.write_all(&[SOCKS5_VERSION, chosen]).await?;
    stream.flush().await?;

    if chosen == METHOD_USER_PASS {
        let (expected_user, expected_pass) = auth.expect("auth present");
        let mut ah = [0u8; 2];
        stream.read_exact(&mut ah).await?;
        if ah[0] != 0x01 {
            return Err(Socks5Error::InvalidProtocol("RFC 1929 版本非法"));
        }
        let ulen = ah[1] as usize;
        let mut ubuf = vec![0u8; ulen];
        stream.read_exact(&mut ubuf).await?;

        let mut plen_b = [0u8; 1];
        stream.read_exact(&mut plen_b).await?;
        let plen = plen_b[0] as usize;
        let mut pbuf = Zeroizing::new(vec![0u8; plen]);
        stream.read_exact(&mut pbuf).await?;

        let user_ok = constant_time_eq(&ubuf, expected_user.as_bytes());
        let pass_ok = constant_time_eq(&pbuf, expected_pass.as_bytes());
        if !(user_ok && pass_ok) {
            stream.write_all(&[0x01, 0x01]).await?;
            stream.flush().await?;
            return Err(Socks5Error::AuthFailed);
        }
        stream.write_all(&[0x01, 0x00]).await?;
        stream.flush().await?;
    }

    // 读取请求头: VER, CMD, RSV, ATYP
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION || req[2] != 0x00 {
        send_reply(stream, REP_GENERAL_FAILURE, None).await.ok();
        return Err(Socks5Error::InvalidProtocol("SOCKS5 请求头 VER/RSV 非法"));
    }
    if req[1] != CMD_CONNECT {
        send_reply(stream, REP_CMD_NOT_SUPPORTED, None).await.ok();
        return Err(Socks5Error::UnsupportedCommand(req[1]));
    }

    let addr = match req[3] {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            TargetAddr::Ipv4(Ipv4Addr::from(b))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            TargetAddr::Ipv6(Ipv6Addr::from(b))
        }
        ATYP_DOMAIN => {
            let mut dlen = [0u8; 1];
            stream.read_exact(&mut dlen).await?;
            let len = dlen[0] as usize;
            if len == 0 {
                send_reply(stream, REP_GENERAL_FAILURE, None).await.ok();
                return Err(Socks5Error::InvalidProtocol("空域名"));
            }
            let mut dbuf = vec![0u8; len];
            stream.read_exact(&mut dbuf).await?;
            let host = match String::from_utf8(dbuf) {
                Ok(h) => h,
                Err(_) => {
                    send_reply(stream, REP_GENERAL_FAILURE, None).await.ok();
                    return Err(Socks5Error::InvalidProtocol("域名非有效 UTF-8"));
                }
            };
            TargetAddr::Domain(host)
        }
        other => {
            send_reply(stream, REP_ATYP_NOT_SUPPORTED, None).await.ok();
            return Err(Socks5Error::UnsupportedAtyp(other));
        }
    };

    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    Ok(OpenTarget { addr, port })
}

/// 将家庭端出站策略/连接错误精确映射为 SOCKS5 回复码，避免所有连接失败都误报为拒绝。
pub fn rep_for_policy_error(err: &PolicyError) -> u8 {
    match err {
        PolicyError::Denied(_) => REP_NOT_ALLOWED,
        PolicyError::ConnectTimeout | PolicyError::DnsTimeout => REP_TTL_EXPIRED,
        PolicyError::ConnectFailed(_) => REP_CONNECTION_REFUSED,
        PolicyError::NetworkUnreachable(_) => REP_NETWORK_UNREACHABLE,
        PolicyError::HostUnreachable(_) | PolicyError::DnsFailed(_) | PolicyError::DnsBusy => {
            REP_HOST_UNREACHABLE
        }
        PolicyError::ConnectGeneral(_) => REP_GENERAL_FAILURE,
    }
}

pub async fn send_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    rep: u8,
    bound: Option<SocketAddr>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.push(SOCKS5_VERSION);
    buf.push(rep);
    buf.push(0x00);
    match bound {
        Some(SocketAddr::V4(s4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&s4.ip().octets());
            buf.extend_from_slice(&s4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(s6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&s6.ip().octets());
            buf.extend_from_slice(&s6.port().to_be_bytes());
        }
        None => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    stream.write_all(&buf).await?;
    stream.flush().await
}

pub fn encode_open_reply(rep: u8, bound: Option<SocketAddr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(rep);
    match bound {
        Some(SocketAddr::V4(s4)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&s4.ip().octets());
            out.extend_from_slice(&s4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(s6)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&s6.ip().octets());
            out.extend_from_slice(&s6.port().to_be_bytes());
        }
        None => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    out
}

pub async fn read_open_reply<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<(u8, Option<SocketAddr>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let rep = hdr[0];
    let atyp = hdr[1];
    let addr = match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "非法的 open_reply ATYP",
            ));
        }
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    let bound = if rep == REP_SUCCEEDED {
        Some(SocketAddr::new(addr, port))
    } else {
        None
    };
    Ok((rep, bound))
}
