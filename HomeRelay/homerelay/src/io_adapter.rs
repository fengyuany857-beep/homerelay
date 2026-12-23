use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::crypto::NoiseTransport;
use crate::protocol::{
    FrameType, FRAME_HEADER_LEN, MAX_CIPHERTEXT_RECORD_LEN, MAX_PLAINTEXT_RECORD_LEN,
};

const RX_BUF_CAP: usize = FRAME_HEADER_LEN + MAX_CIPHERTEXT_RECORD_LEN;

enum ReadState {
    NeedHeader,
    NeedBody { len: usize },
    Plain { pos: usize, len: usize },
    Eof,
    Failed,
}

enum WriteState {
    Idle,
    Sending { pos: usize, len: usize },
    Failed,
}

/// 将已完成 Noise 认证与 READY/ACK 的传输层包装为 Tokio 异步字节流。
/// 上层 yamux 通过 `tokio_util::compat::TokioAsyncReadCompatExt::compat()` 接入。
///
/// 优化点：
/// - 使用固定大小接收缓冲 `rx_buf` 合并帧头与帧体（以及粘包到达的下一帧），
///   避免每条加密记录至少触发 2 次 `read` 系统调用。
///
/// 安全性与一致性约束：
/// - 每条传输帧长度在解密前严格校验 `<= MAX_CIPHERTEXT_RECORD_LEN`。
/// - 单方向严格保序；任何帧格式、认证、nonce 或不确定写入错误立即进入 `Failed` 终态，
///   由上层关闭整个会话，绝不重试单条加密记录。
pub struct NoiseFramedStream<S> {
    inner: S,
    transport: NoiseTransport,
    read_state: ReadState,
    rx_buf: Box<[u8; RX_BUF_CAP]>,
    rx_pos: usize,
    rx_end: usize,
    plain_in: Box<[u8; MAX_PLAINTEXT_RECORD_LEN]>,
    write_state: WriteState,
    raw_out: Box<[u8; FRAME_HEADER_LEN + MAX_CIPHERTEXT_RECORD_LEN]>,
}

impl<S> NoiseFramedStream<S> {
    pub fn new(inner: S, transport: NoiseTransport) -> Self {
        Self {
            inner,
            transport,
            read_state: ReadState::NeedHeader,
            rx_buf: Box::new([0u8; RX_BUF_CAP]),
            rx_pos: 0,
            rx_end: 0,
            plain_in: Box::new([0u8; MAX_PLAINTEXT_RECORD_LEN]),
            write_state: WriteState::Idle,
            raw_out: Box::new([0u8; FRAME_HEADER_LEN + MAX_CIPHERTEXT_RECORD_LEN]),
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn transport_stats(&self) -> (u64, u64) {
        (
            self.transport.sent_messages(),
            self.transport.recv_messages(),
        )
    }

    /// 紧凑化未消费字节到缓冲区起始位置，保证后续可连续读取一整帧。
    fn compact_rx(&mut self) {
        if self.rx_pos == 0 {
            return;
        }
        let rem = self.rx_end - self.rx_pos;
        if rem > 0 {
            self.rx_buf.copy_within(self.rx_pos..self.rx_end, 0);
        }
        self.rx_pos = 0;
        self.rx_end = rem;
    }

    fn poll_fill_rx(&mut self, inner: &mut S, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        if self.rx_end - self.rx_pos >= need {
            return Poll::Ready(Ok(self.rx_end - self.rx_pos));
        }
        if self.rx_pos > 0 && (self.rx_buf.len() - self.rx_pos < need || self.rx_end == self.rx_buf.len()) {
            self.compact_rx();
        }
        let mut rb = ReadBuf::new(&mut self.rx_buf[self.rx_end..]);
        match Pin::new(inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                self.rx_end += n;
                Poll::Ready(Ok(n))
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseFramedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Noise 加密流已因协议或认证错误终止",
                    )));
                }
                ReadState::Plain { pos, len } => {
                    let avail = *len - *pos;
                    let take = avail.min(dst.remaining());
                    dst.put_slice(&this.plain_in[*pos..*pos + take]);
                    *pos += take;
                    if *pos == *len {
                        this.read_state = ReadState::NeedHeader;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::NeedHeader => {
                    let avail = this.rx_end - this.rx_pos;
                    if avail < FRAME_HEADER_LEN {
                        match this.poll_fill_rx(&mut this.inner, cx, FRAME_HEADER_LEN) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.read_state = ReadState::Failed;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(0)) => {
                                if this.rx_end - this.rx_pos == 0 {
                                    this.read_state = ReadState::Eof;
                                    return Poll::Ready(Ok(()));
                                } else {
                                    this.read_state = ReadState::Failed;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "帧头被截断",
                                    )));
                                }
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }

                    let h0 = this.rx_buf[this.rx_pos];
                    let h1 = this.rx_buf[this.rx_pos + 1];
                    let h2 = this.rx_buf[this.rx_pos + 2];
                    this.rx_pos += FRAME_HEADER_LEN;

                    let ft = match FrameType::from_byte(h0) {
                        Ok(ft) => ft,
                        Err(e) => {
                            this.read_state = ReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };
                    let flen = u16::from_be_bytes([h1, h2]) as usize;
                    if ft == FrameType::Close {
                        if flen != 0 {
                            this.read_state = ReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "非法非零 Close 帧",
                            )));
                        }
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    if ft != FrameType::Transport || flen == 0 || flen > MAX_CIPHERTEXT_RECORD_LEN {
                        this.read_state = ReadState::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "传输帧类型或长度非法",
                        )));
                    }
                    this.read_state = ReadState::NeedBody { len: flen };
                }
                ReadState::NeedBody { len } => {
                    let target_len = *len;
                    let avail = this.rx_end - this.rx_pos;
                    if avail < target_len {
                        match this.poll_fill_rx(&mut this.inner, cx, target_len) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.read_state = ReadState::Failed;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.read_state = ReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "帧体被截断",
                                )));
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }

                    let start = this.rx_pos;
                    let end = start + target_len;
                    let pt_len = match this
                        .transport
                        .decrypt_record(&this.rx_buf[start..end], &mut *this.plain_in)
                    {
                        Ok(l) => l,
                        Err(e) => {
                            this.read_state = ReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };
                    this.rx_pos = end;
                    if this.rx_pos == this.rx_end {
                        this.rx_pos = 0;
                        this.rx_end = 0;
                    }
                    if pt_len == 0 {
                        this.read_state = ReadState::NeedHeader;
                    } else {
                        this.read_state = ReadState::Plain {
                            pos: 0,
                            len: pt_len,
                        };
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseFramedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            match &mut this.write_state {
                WriteState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Noise 加密流写入已终止",
                    )));
                }
                WriteState::Sending { pos, len } => {
                    let total = *len;
                    while *pos < total {
                        match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out[*pos..total]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.write_state = WriteState::Failed;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.write_state = WriteState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "底层写入返回 0 字节",
                                )));
                            }
                            Poll::Ready(Ok(n)) => *pos += n,
                        }
                    }
                    this.write_state = WriteState::Idle;
                }
                WriteState::Idle => {
                    if src.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let chunk_len = src.len().min(MAX_PLAINTEXT_RECORD_LEN);
                    let ct_len = match this
                        .transport
                        .encrypt_record(&src[..chunk_len], &mut this.raw_out[FRAME_HEADER_LEN..])
                    {
                        Ok(l) => l,
                        Err(e) => {
                            this.write_state = WriteState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };
                    let ct_u16 = ct_len as u16;
                    this.raw_out[0] = FrameType::Transport as u8;
                    this.raw_out[1..3].copy_from_slice(&ct_u16.to_be_bytes());
                    let total = FRAME_HEADER_LEN + ct_len;
                    let mut pos = 0usize;
                    while pos < total {
                        match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out[pos..total]) {
                            Poll::Pending => {
                                this.write_state = WriteState::Sending { pos, len: total };
                                return Poll::Ready(Ok(chunk_len));
                            }
                            Poll::Ready(Err(e)) => {
                                this.write_state = WriteState::Failed;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.write_state = WriteState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "底层写入返回 0 字节",
                                )));
                            }
                            Poll::Ready(Ok(n)) => pos += n,
                        }
                    }
                    return Poll::Ready(Ok(chunk_len));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.write_state {
                WriteState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Noise 加密流已失败",
                    )));
                }
                WriteState::Sending { pos, len } => {
                    let total = *len;
                    while *pos < total {
                        match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out[*pos..total]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.write_state = WriteState::Failed;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(0)) => {
                                this.write_state = WriteState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "底层 flush 写入返回 0 字节",
                                )));
                            }
                            Poll::Ready(Ok(n)) => *pos += n,
                        }
                    }
                    this.write_state = WriteState::Idle;
                }
                WriteState::Idle => return Pin::new(&mut this.inner).poll_flush(cx),
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.get_mut().inner).poll_shutdown(cx),
        }
    }
}
