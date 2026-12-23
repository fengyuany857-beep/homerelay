use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::protocol::{
    decode_ready, decode_ready_ack, encode_ready, encode_ready_ack, read_frame, write_frame,
    FrameType, ProtocolError, MAX_CIPHERTEXT_RECORD_LEN, MAX_HANDSHAKE_FRAME_LEN,
    MAX_PLAINTEXT_RECORD_LEN, PROTOCOL_PROLOGUE,
};

pub const NOISE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
/// 保守的会话生命周期上限，远低于 64 位 ChaChaPoly nonce 空间，到期后主动轮换重连。
pub const MAX_SESSION_MESSAGES: u64 = 1 << 30;
pub const MAX_SESSION_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const REPLAY_CACHE_CAP: usize = 512;

#[derive(Debug)]
pub enum CryptoError {
    Snow(String),
    Protocol(ProtocolError),
    ReplayDetected,
    ReadyMismatch,
    SessionExpired,
    Rng(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Snow(m) => write!(f, "Noise 加密/认证错误: {m}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::ReplayDetected => write!(f, "检测到重放的初始握手消息"),
            Self::ReadyMismatch => write!(f, "READY/ACK 会话绑定校验失败"),
            Self::SessionExpired => write!(f, "加密会话达到安全生命周期上限，需轮换"),
            Self::Rng(m) => write!(f, "操作系统随机数错误: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<snow::Error> for CryptoError {
    fn from(e: snow::Error) -> Self {
        Self::Snow(e.to_string())
    }
}

impl From<ProtocolError> for CryptoError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

/// 生成 32 字节密码学安全随机 PSK 的十六进制表示。
pub fn generate_psk_hex() -> Result<String, CryptoError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| CryptoError::Rng(e.to_string()))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// 生成 16 字节随机挑战 nonce。
pub fn random_nonce_16() -> Result<[u8; 16], CryptoError> {
    let mut n = [0u8; 16];
    getrandom::fill(&mut n).map_err(|e| CryptoError::Rng(e.to_string()))?;
    Ok(n)
}

/// 有界重放缓存：记录最近已接受的客户端临时公钥（NNpsk0 消息 1 前 32 字节）。
pub struct ReplayCache {
    inner: Mutex<VecDeque<[u8; 32]>>,
    cap: usize,
}

impl ReplayCache {
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(cap.min(REPLAY_CACHE_CAP))),
            cap: cap.max(1),
        }
    }

    pub fn check_and_record(&self, ephemeral: &[u8]) -> bool {
        if ephemeral.len() < 32 {
            return false;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&ephemeral[..32]);
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.iter().any(|existing| existing == &key) {
            return false;
        }
        if q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back(key);
        true
    }
}

/// 由 Noise 握手哈希与挑战 nonce 派生 16 字节绑定摘要（用于 READY_ACK）。
/// 复用 Noise 已经绑定到本次新鲜临时密钥对的 handshake_hash。
fn compute_ready_bind_tag(handshake_hash: &[u8], nonce: &[u8; 16]) -> [u8; 16] {
    let mut tag = [0u8; 16];
    for i in 0..16 {
        let h1 = handshake_hash.get(i).copied().unwrap_or(0);
        let h2 = handshake_hash.get(i + 16).copied().unwrap_or(0);
        tag[i] = h1 ^ h2 ^ nonce[i] ^ 0xA5;
    }
    tag
}

/// 封装已完成认证与 READY/ACK 确认的 Noise 传输状态。
pub struct NoiseTransport {
    state: TransportState,
    sent_msgs: u64,
    recv_msgs: u64,
    created_at: Instant,
    max_msgs: u64,
    max_age: Duration,
}

impl NoiseTransport {
    pub fn new(state: TransportState) -> Self {
        Self {
            state,
            sent_msgs: 0,
            recv_msgs: 0,
            created_at: Instant::now(),
            max_msgs: MAX_SESSION_MESSAGES,
            max_age: MAX_SESSION_AGE,
        }
    }

    pub fn encrypt_record(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_RECORD_LEN {
            return Err(CryptoError::Protocol(ProtocolError::FrameTooLarge {
                len: plaintext.len(),
                max: MAX_PLAINTEXT_RECORD_LEN,
            }));
        }
        if self.sent_msgs >= self.max_msgs || self.created_at.elapsed() >= self.max_age {
            return Err(CryptoError::SessionExpired);
        }
        let n = self.state.write_message(plaintext, out)?;
        self.sent_msgs = self.sent_msgs.saturating_add(1);
        Ok(n)
    }

    pub fn decrypt_record(
        &mut self,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if self.recv_msgs >= self.max_msgs || self.created_at.elapsed() >= self.max_age {
            return Err(CryptoError::SessionExpired);
        }
        let n = self.state.read_message(ciphertext, out)?;
        self.recv_msgs = self.recv_msgs.saturating_add(1);
        Ok(n)
    }

    pub fn sent_messages(&self) -> u64 {
        self.sent_msgs
    }

    pub fn recv_messages(&self) -> u64 {
        self.recv_msgs
    }
}

fn build_initiator(psk: &[u8; 32]) -> Result<HandshakeState, CryptoError> {
    let params = NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| CryptoError::Snow(e.to_string()))?;
    Ok(Builder::new(params)
        .psk(0, psk)?
        .prologue(PROTOCOL_PROLOGUE)?
        .build_initiator()?)
}

fn build_responder(psk: &[u8; 32]) -> Result<HandshakeState, CryptoError> {
    let params = NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| CryptoError::Snow(e.to_string()))?;
    Ok(Builder::new(params)
        .psk(0, psk)?
        .prologue(PROTOCOL_PROLOGUE)?
        .build_responder()?)
}

/// 客户端（Initiator）执行 Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s 握手，
/// 并完成加密通道内的 READY / READY_ACK 确认。
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    psk: &[u8; 32],
) -> Result<NoiseTransport, CryptoError> {
    let mut hs = build_initiator(psk)?;
    let mut msg_buf = vec![0u8; MAX_HANDSHAKE_FRAME_LEN];
    let mut read_buf = Vec::with_capacity(MAX_HANDSHAKE_FRAME_LEN);
    let mut scratch = vec![0u8; MAX_HANDSHAKE_FRAME_LEN];

    // -> e
    let len = hs.write_message(&[], &mut msg_buf)?;
    write_frame(stream, FrameType::Handshake, &msg_buf[..len]).await?;

    // <- e, ee
    let ft = read_frame(stream, FrameType::Handshake, &mut read_buf).await?;
    if ft == FrameType::Close {
        return Err(CryptoError::Protocol(ProtocolError::UnexpectedEof));
    }
    let _ = hs.read_message(&read_buf, &mut scratch)?;

    let hs_hash = hs.get_handshake_hash().to_vec();
    let mut transport = NoiseTransport::new(hs.into_transport_mode()?);

    // 接收服务端加密 READY 挑战
    let mut enc_buf = vec![0u8; MAX_CIPHERTEXT_RECORD_LEN];
    let mut pt_buf = vec![0u8; MAX_PLAINTEXT_RECORD_LEN];
    let ft = read_frame(stream, FrameType::Transport, &mut read_buf).await?;
    if ft == FrameType::Close {
        return Err(CryptoError::Protocol(ProtocolError::UnexpectedEof));
    }
    let pt_len = transport.decrypt_record(&read_buf, &mut pt_buf)?;
    let nonce = decode_ready(&pt_buf[..pt_len])?;

    // 回送绑定到本次 handshake_hash 与 nonce 的 READY_ACK
    let tag = compute_ready_bind_tag(&hs_hash, &nonce);
    let ack = encode_ready_ack(&nonce, &tag);
    let ct_len = transport.encrypt_record(&ack, &mut enc_buf)?;
    write_frame(stream, FrameType::Transport, &enc_buf[..ct_len]).await?;

    Ok(transport)
}

/// 服务端（Responder）执行 Noise_NNpsk0 握手与重放检测，
/// 并要求客户端返回正确的加密 READY_ACK 后才返回可用传输层。
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    psk: &[u8; 32],
    replay_cache: &ReplayCache,
) -> Result<NoiseTransport, CryptoError> {
    let mut hs = build_responder(psk)?;
    let mut msg_buf = vec![0u8; MAX_HANDSHAKE_FRAME_LEN];
    let mut read_buf = Vec::with_capacity(MAX_HANDSHAKE_FRAME_LEN);
    let mut scratch = vec![0u8; MAX_HANDSHAKE_FRAME_LEN];

    // <- e
    let ft = read_frame(stream, FrameType::Handshake, &mut read_buf).await?;
    if ft == FrameType::Close {
        return Err(CryptoError::Protocol(ProtocolError::UnexpectedEof));
    }
    if !replay_cache.check_and_record(&read_buf) {
        return Err(CryptoError::ReplayDetected);
    }
    let _ = hs.read_message(&read_buf, &mut scratch)?;

    // -> e, ee
    let len = hs.write_message(&[], &mut msg_buf)?;
    write_frame(stream, FrameType::Handshake, &msg_buf[..len]).await?;

    let hs_hash = hs.get_handshake_hash().to_vec();
    let mut transport = NoiseTransport::new(hs.into_transport_mode()?);

    // 发送加密 READY 挑战
    let nonce = random_nonce_16()?;
    let ready = encode_ready(&nonce);
    let mut enc_buf = vec![0u8; MAX_CIPHERTEXT_RECORD_LEN];
    let ct_len = transport.encrypt_record(&ready, &mut enc_buf)?;
    write_frame(stream, FrameType::Transport, &enc_buf[..ct_len]).await?;

    // 等待客户端 READY_ACK 并严格校验 nonce 与 handshake_hash 绑定
    let ft = read_frame(stream, FrameType::Transport, &mut read_buf).await?;
    if ft == FrameType::Close {
        return Err(CryptoError::Protocol(ProtocolError::UnexpectedEof));
    }
    let mut pt_buf = vec![0u8; MAX_PLAINTEXT_RECORD_LEN];
    let pt_len = transport.decrypt_record(&read_buf, &mut pt_buf)?;
    let (echo_nonce, tag) = decode_ready_ack(&pt_buf[..pt_len])?;
    let expected_tag = compute_ready_bind_tag(&hs_hash, &nonce);
    if echo_nonce != nonce || tag != expected_tag {
        return Err(CryptoError::ReadyMismatch);
    }

    Ok(transport)
}
