use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 协议身份与版本绑定（作为 Noise prologue 混入握手哈希）。
pub const PROTOCOL_PROLOGUE: &[u8] = b"HomeRelay/v1/Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
pub const PROTOCOL_VERSION: u8 = 1;

/// Noise 握手帧长度上限（字节）。
pub const MAX_HANDSHAKE_FRAME_LEN: usize = 1024;
/// 单条加密记录的明文上限：16 KiB。
pub const MAX_PLAINTEXT_RECORD_LEN: usize = 16 * 1024;
/// Noise ChaChaPoly AEAD 认证标签长度。
pub const NOISE_TAG_LEN: usize = 16;
/// 单条加密记录在 TCP 上的密文上限（明文 + AEAD tag）。
pub const MAX_CIPHERTEXT_RECORD_LEN: usize = MAX_PLAINTEXT_RECORD_LEN + NOISE_TAG_LEN;
/// 外层二进制帧头长度：1 字节类型 + 2 字节大端长度。
pub const FRAME_HEADER_LEN: usize = 3;

/// yamux 单个数据帧切分上限，保证每个 yamux 帧能落入单条 16 KiB Noise 明文记录。
pub const YAMUX_SPLIT_SEND_SIZE: usize = MAX_PLAINTEXT_RECORD_LEN - 32;

/// 外层帧类型（区分握手阶段与传输阶段）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Handshake = 0x01,
    Transport = 0x02,
    Close = 0x03,
}

impl FrameType {
    pub fn from_byte(b: u8) -> Result<Self, ProtocolError> {
        match b {
            0x01 => Ok(Self::Handshake),
            0x02 => Ok(Self::Transport),
            0x03 => Ok(Self::Close),
            other => Err(ProtocolError::InvalidFrameType(other)),
        }
    }
}

/// 认证后 READY/ACK 与控制流消息类型。
pub const MSG_READY: u8 = 0x10;
pub const MSG_READY_ACK: u8 = 0x11;
pub const MSG_CTRL_PING: u8 = 0x20;
pub const MSG_CTRL_PONG: u8 = 0x21;
pub const MSG_STREAM_KIND_CONTROL: u8 = 0x01;
pub const MSG_STREAM_KIND_PROXY: u8 = 0x02;

/// 目标地址类型（与 RFC 1928 ATYP 一致）。
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// 最大控制/握手消息负载。
pub const MAX_READY_PAYLOAD_LEN: usize = 64;
pub const MAX_OPEN_REQ_LEN: usize = 262; // 1 kind + 1 atyp + 1 len + 255 host + 2 port + 2 reserve

#[derive(Debug, Clone)]
pub enum ProtocolError {
    Io(String),
    UnexpectedEof,
    InvalidFrameType(u8),
    UnexpectedPhase { expected: FrameType, got: FrameType },
    FrameTooLarge { len: usize, max: usize },
    ZeroLengthFrame,
    InvalidMessage(String),
    VersionMismatch(u8),
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "协议 I/O 错误: {m}"),
            Self::UnexpectedEof => write!(f, "连接在帧边界前意外断开 (EOF)"),
            Self::InvalidFrameType(b) => write!(f, "非法帧类型: 0x{b:02x}"),
            Self::UnexpectedPhase { expected, got } => {
                write!(f, "帧阶段不匹配: 期望 {expected:?}, 实际 {got:?}")
            }
            Self::FrameTooLarge { len, max } => write!(f, "帧长度 {len} 超过上限 {max}"),
            Self::ZeroLengthFrame => write!(f, "非法零长度帧"),
            Self::InvalidMessage(m) => write!(f, "非法协议消息: {m}"),
            Self::VersionMismatch(v) => write!(f, "不支持的协议版本: {v}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<std::io::Error> for ProtocolError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(e.to_string())
        }
    }
}

/// 写入一帧到异步字节流（单次写满头与体，避免部分帧状态混乱）。
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_type: FrameType,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    let max_len = match frame_type {
        FrameType::Handshake => MAX_HANDSHAKE_FRAME_LEN,
        FrameType::Transport => MAX_CIPHERTEXT_RECORD_LEN,
        FrameType::Close => 0,
    };
    if payload.len() > max_len {
        return Err(ProtocolError::FrameTooLarge {
            len: payload.len(),
            max: max_len,
        });
    }
    if frame_type != FrameType::Close && payload.is_empty() {
        return Err(ProtocolError::ZeroLengthFrame);
    }
    let len_u16 = u16::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge {
        len: payload.len(),
        max: u16::MAX as usize,
    })?;
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = frame_type as u8;
    header[1..3].copy_from_slice(&len_u16.to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// 读取一帧并在分配前严格校验长度上限与阶段类型。
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected: FrameType,
    buf: &mut Vec<u8>,
) -> Result<FrameType, ProtocolError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(ProtocolError::UnexpectedEof);
        }
        Err(e) => return Err(ProtocolError::Io(e.to_string())),
    }
    let got = FrameType::from_byte(header[0])?;
    let len = u16::from_be_bytes([header[1], header[2]]) as usize;
    if got == FrameType::Close {
        if len != 0 {
            return Err(ProtocolError::FrameTooLarge { len, max: 0 });
        }
        buf.clear();
        return Ok(FrameType::Close);
    }
    if got != expected {
        return Err(ProtocolError::UnexpectedPhase { expected, got });
    }
    let max_len = match expected {
        FrameType::Handshake => MAX_HANDSHAKE_FRAME_LEN,
        FrameType::Transport => MAX_CIPHERTEXT_RECORD_LEN,
        FrameType::Close => 0,
    };
    if len == 0 {
        return Err(ProtocolError::ZeroLengthFrame);
    }
    if len > max_len {
        return Err(ProtocolError::FrameTooLarge { len, max: max_len });
    }
    buf.resize(len, 0);
    reader.read_exact(buf).await?;
    Ok(got)
}

/// 编码 READY 负载: [MSG_READY(1)][VERSION(1)][CHALLENGE_NONCE(16)]
pub fn encode_ready(nonce: &[u8; 16]) -> [u8; 18] {
    let mut out = [0u8; 18];
    out[0] = MSG_READY;
    out[1] = PROTOCOL_VERSION;
    out[2..18].copy_from_slice(nonce);
    out
}

pub fn decode_ready(data: &[u8]) -> Result<[u8; 16], ProtocolError> {
    if data.len() != 18 || data[0] != MSG_READY {
        return Err(ProtocolError::InvalidMessage("无效的 READY 帧".into()));
    }
    if data[1] != PROTOCOL_VERSION {
        return Err(ProtocolError::VersionMismatch(data[1]));
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&data[2..18]);
    Ok(nonce)
}

/// 编码 READY_ACK 负载: [MSG_READY_ACK(1)][VERSION(1)][ECHO_NONCE(16)][BIND_HASH(16)]
pub fn encode_ready_ack(nonce: &[u8; 16], bind_tag: &[u8; 16]) -> [u8; 34] {
    let mut out = [0u8; 34];
    out[0] = MSG_READY_ACK;
    out[1] = PROTOCOL_VERSION;
    out[2..18].copy_from_slice(nonce);
    out[18..34].copy_from_slice(bind_tag);
    out
}

pub fn decode_ready_ack(data: &[u8]) -> Result<([u8; 16], [u8; 16]), ProtocolError> {
    if data.len() != 34 || data[0] != MSG_READY_ACK {
        return Err(ProtocolError::InvalidMessage("无效的 READY_ACK 帧".into()));
    }
    if data[1] != PROTOCOL_VERSION {
        return Err(ProtocolError::VersionMismatch(data[1]));
    }
    let mut nonce = [0u8; 16];
    let mut tag = [0u8; 16];
    nonce.copy_from_slice(&data[2..18]);
    tag.copy_from_slice(&data[18..34]);
    Ok((nonce, tag))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4(std::net::Ipv4Addr),
    Ipv6(std::net::Ipv6Addr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenTarget {
    pub addr: TargetAddr,
    pub port: u16,
}

impl OpenTarget {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut buf = Vec::with_capacity(1 + 1 + 1 + 255 + 2);
        buf.push(MSG_STREAM_KIND_PROXY);
        match &self.addr {
            TargetAddr::Ipv4(ip) => {
                buf.push(ATYP_IPV4);
                buf.extend_from_slice(&ip.octets());
            }
            TargetAddr::Ipv6(ip) => {
                buf.push(ATYP_IPV6);
                buf.extend_from_slice(&ip.octets());
            }
            TargetAddr::Domain(host) => {
                if host.is_empty() || host.len() > 255 {
                    return Err(ProtocolError::InvalidMessage("域名长度非法".into()));
                }
                buf.push(ATYP_DOMAIN);
                buf.push(host.len() as u8);
                buf.extend_from_slice(host.as_bytes());
            }
        }
        buf.extend_from_slice(&self.port.to_be_bytes());
        Ok(buf)
    }

    pub fn decode_after_kind(data: &[u8]) -> Result<Self, ProtocolError> {
        if data.is_empty() {
            return Err(ProtocolError::InvalidMessage("空的目标地址消息".into()));
        }
        let atyp = data[0];
        let mut idx = 1;
        let addr = match atyp {
            ATYP_IPV4 => {
                if data.len() != idx + 4 + 2 {
                    return Err(ProtocolError::InvalidMessage("IPv4 目标长度错误".into()));
                }
                let mut o = [0u8; 4];
                o.copy_from_slice(&data[idx..idx + 4]);
                idx += 4;
                TargetAddr::Ipv4(std::net::Ipv4Addr::from(o))
            }
            ATYP_IPV6 => {
                if data.len() != idx + 16 + 2 {
                    return Err(ProtocolError::InvalidMessage("IPv6 目标长度错误".into()));
                }
                let mut o = [0u8; 16];
                o.copy_from_slice(&data[idx..idx + 16]);
                idx += 16;
                TargetAddr::Ipv6(std::net::Ipv6Addr::from(o))
            }
            ATYP_DOMAIN => {
                if data.len() < idx + 1 + 2 {
                    return Err(ProtocolError::InvalidMessage("域名目标过短".into()));
                }
                let dlen = data[idx] as usize;
                idx += 1;
                if dlen == 0 || data.len() != idx + dlen + 2 {
                    return Err(ProtocolError::InvalidMessage("域名目标长度不匹配".into()));
                }
                let host = std::str::from_utf8(&data[idx..idx + dlen])
                    .map_err(|_| ProtocolError::InvalidMessage("域名非有效 UTF-8".into()))?
                    .to_string();
                idx += dlen;
                TargetAddr::Domain(host)
            }
            _ => return Err(ProtocolError::InvalidMessage("未知 ATYP".into())),
        };
        let port = u16::from_be_bytes([data[idx], data[idx + 1]]);
        Ok(Self { addr, port })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_roundtrip() {
        let nonce = [7u8; 16];
        let enc = encode_ready(&nonce);
        assert_eq!(decode_ready(&enc).unwrap(), nonce);
        let mut bad = enc;
        bad[1] = 99;
        assert!(decode_ready(&bad).is_err());
    }

    #[test]
    fn target_encode_decode() {
        let t = OpenTarget {
            addr: TargetAddr::Domain("example.org".into()),
            port: 443,
        };
        let raw = t.encode().unwrap();
        assert_eq!(raw[0], MSG_STREAM_KIND_PROXY);
        let dec = OpenTarget::decode_after_kind(&raw[1..]).unwrap();
        assert_eq!(dec, t);
    }
}
