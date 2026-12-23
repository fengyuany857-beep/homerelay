use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::time::timeout;
use zeroize::Zeroizing;

use homerelay::config::parse_psk_hex;
use homerelay::crypto::{client_handshake, server_handshake, NoiseTransport, ReplayCache};
use homerelay::io_adapter::NoiseFramedStream;
use homerelay::protocol::{
    FrameType, FRAME_HEADER_LEN, MAX_CIPHERTEXT_RECORD_LEN, MAX_PLAINTEXT_RECORD_LEN,
};

fn test_psk() -> Zeroizing<[u8; 32]> {
    parse_psk_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("valid test psk")
}

/// 通过内存 duplex 完成一次真实 Noise_NNpsk0 握手与 READY/ACK，返回两端传输状态。
async fn transport_pair() -> (NoiseTransport, NoiseTransport) {
    let (mut cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
    let psk_cli = test_psk();
    let psk_srv = test_psk();
    let cache = ReplayCache::new(16);
    let (cli, srv) = tokio::join!(
        client_handshake(&mut cli_io, &psk_cli),
        server_handshake(&mut srv_io, &psk_srv, &cache),
    );
    (
        cli.expect("client handshake"),
        srv.expect("server handshake"),
    )
}

fn encrypt_frame(transport: &mut NoiseTransport, plaintext: &[u8]) -> Vec<u8> {
    let mut ct = vec![0u8; MAX_CIPHERTEXT_RECORD_LEN];
    let n = transport
        .encrypt_record(plaintext, &mut ct)
        .expect("encrypt record");
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + n);
    frame.push(FrameType::Transport as u8);
    frame.extend_from_slice(&(n as u16).to_be_bytes());
    frame.extend_from_slice(&ct[..n]);
    frame
}

fn raw_frame(ft: u8, len: u16, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    frame.push(ft);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

fn close_frame() -> Vec<u8> {
    raw_frame(FrameType::Close as u8, 0, &[])
}

struct ReaderState {
    queue: VecDeque<Vec<u8>>,
    eof: bool,
    waker: Option<Waker>,
    /// 每次 poll_read 最多返回的字节数；0 表示不限制（但仍只消费一个队列片段）。
    max_per_poll: usize,
    polls: usize,
}

#[derive(Clone)]
struct ReaderControl {
    state: Arc<Mutex<ReaderState>>,
}

impl ReaderControl {
    fn new(max_per_poll: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(ReaderState {
                queue: VecDeque::new(),
                eof: false,
                waker: None,
                max_per_poll,
                polls: 0,
            })),
        }
    }

    fn reader(&self) -> ScriptedReader {
        ScriptedReader {
            state: self.state.clone(),
        }
    }

    fn feed(&self, bytes: impl Into<Vec<u8>>) {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return;
        }
        let waker = {
            let mut st = self.state.lock().expect("reader state lock");
            st.queue.push_back(bytes);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn finish(&self) {
        let waker = {
            let mut st = self.state.lock().expect("reader state lock");
            st.eof = true;
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn polls(&self) -> usize {
        self.state.lock().expect("reader state lock").polls
    }
}

struct ScriptedReader {
    state: Arc<Mutex<ReaderState>>,
}

impl AsyncRead for ScriptedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock().expect("reader state lock");
        st.polls += 1;
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let max_take = if st.max_per_poll == 0 {
            usize::MAX
        } else {
            st.max_per_poll
        };
        loop {
            let Some(front) = st.queue.front_mut() else {
                if st.eof {
                    return Poll::Ready(Ok(()));
                }
                st.waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            if front.is_empty() {
                st.queue.pop_front();
                continue;
            }
            let take = front.len().min(dst.remaining()).min(max_take);
            let bytes: Vec<u8> = front.drain(..take).collect();
            if front.is_empty() {
                st.queue.pop_front();
            }
            drop(st);
            dst.put_slice(&bytes);
            return Poll::Ready(Ok(()));
        }
    }
}

#[derive(Default)]
struct CountingWaker {
    wakes: AtomicUsize,
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let inner = Arc::new(CountingWaker::default());
    let waker = Waker::from(inner.clone());
    (inner, waker)
}

/// 类别 1：帧头/帧体按任意片段（逐字节或不等长）到达时，接收状态机不丢失、不错位。
#[tokio::test]
async fn framing_fragmented_headers_and_bodies() {
    let (mut sender, recv) = transport_pair().await;
    let p1 = b"fragmented-header-and-body-record".to_vec();
    let p2: Vec<u8> = (0..300u32).map(|i| (i * 13 % 251) as u8).collect();
    let f1 = encrypt_frame(&mut sender, &p1);
    let f2 = encrypt_frame(&mut sender, &p2);

    let ctl = ReaderControl::new(1);
    let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
    assert_eq!(stream.transport_stats().1, 1);

    // 将帧头拆成 1+2 字节、帧体拆成不等长片段，并按逐字节读取上限投喂。
    let mut all = Vec::new();
    all.extend_from_slice(&f1[..1]);
    all.extend_from_slice(&f1[1..FRAME_HEADER_LEN]);
    all.extend_from_slice(&f1[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 7]);
    all.extend_from_slice(&f1[FRAME_HEADER_LEN + 7..]);
    all.extend_from_slice(&f2);
    for fragment in [
        all[..1].to_vec(),
        all[1..3].to_vec(),
        all[3..10].to_vec(),
        all[10..f1.len()].to_vec(),
        f2[..1].to_vec(),
        f2[1..3].to_vec(),
        f2[3..f2.len() / 2].to_vec(),
        f2[f2.len() / 2..].to_vec(),
    ] {
        ctl.feed(fragment);
    }

    let mut got1 = vec![0u8; p1.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got1))
        .await
        .expect("fragmented record 1 timed out")
        .expect("fragmented record 1 read failed");
    assert_eq!(got1, p1);

    let mut got2 = vec![0u8; p2.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got2))
        .await
        .expect("fragmented record 2 timed out")
        .expect("fragmented record 2 read failed");
    assert_eq!(got2, p2);
    assert_eq!(stream.transport_stats().1, 3);
    assert!(ctl.polls() > 4, "reader should have been polled repeatedly");
}

/// 类别 2：多条记录粘包 + 后续记录仅部分到达，先返回已完整记录，剩余部分到达后继续。
#[tokio::test]
async fn framing_coalesced_records_and_partial_following() {
    let (mut sender, recv) = transport_pair().await;
    let p1: Vec<u8> = (0..64u8).collect();
    let p2: Vec<u8> = (0..160u8).map(|i| i.wrapping_mul(3)).collect();
    let p3: Vec<u8> = (0..200u8).map(|i| i.wrapping_mul(7)).collect();
    let f1 = encrypt_frame(&mut sender, &p1);
    let f2 = encrypt_frame(&mut sender, &p2);
    let f3 = encrypt_frame(&mut sender, &p3);
    let split = FRAME_HEADER_LEN + f3[FRAME_HEADER_LEN..].len() / 2;

    let ctl = ReaderControl::new(0);
    let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&f1);
    coalesced.extend_from_slice(&f2);
    coalesced.extend_from_slice(&f3[..split]);
    ctl.feed(coalesced);

    let mut got1 = vec![0u8; p1.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got1))
        .await
        .expect("record 1 timed out")
        .expect("record 1 failed");
    assert_eq!(got1, p1);
    let mut got2 = vec![0u8; p2.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got2))
        .await
        .expect("record 2 timed out")
        .expect("record 2 failed");
    assert_eq!(got2, p2);

    // 第 3 条记录帧体尚未完整：必须 Pending 等待，不能返回部分/未认证明文。
    let mut tmp = [0u8; 32];
    assert!(
        timeout(Duration::from_millis(60), stream.read(&mut tmp))
            .await
            .is_err(),
        "partial following record must not be returned early"
    );

    ctl.feed(f3[split..].to_vec());
    let mut got3 = vec![0u8; p3.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got3))
        .await
        .expect("record 3 timed out")
        .expect("record 3 failed");
    assert_eq!(got3, p3);
    assert_eq!(stream.transport_stats().1, 4);
}

/// 类别 3：最大明文记录（16 KiB）对应最大密文帧恰好填满接收缓冲；残留前缀触发压实后仍可解密。
#[tokio::test]
async fn framing_max_record_and_compaction_at_capacity() {
    let (mut sender, recv) = transport_pair().await;
    let p1: Vec<u8> = (0..200u32).map(|i| (i * 5 % 251) as u8).collect();
    let max_plain: Vec<u8> = (0..MAX_PLAINTEXT_RECORD_LEN)
        .map(|i| (i % 251) as u8)
        .collect();
    let p3 = b"after-max-record".to_vec();
    let f1 = encrypt_frame(&mut sender, &p1);
    let f2 = encrypt_frame(&mut sender, &max_plain);
    let f3 = encrypt_frame(&mut sender, &p3);
    assert_eq!(f2.len(), FRAME_HEADER_LEN + MAX_CIPHERTEXT_RECORD_LEN);

    let ctl = ReaderControl::new(0);
    let mut stream = NoiseFramedStream::new(ctl.reader(), recv);

    // 先喂第 1 条完整记录 + 第 2 条最大记录的前 100 字节，制造非零残留前缀。
    let head_len = 100;
    let mut initial = Vec::new();
    initial.extend_from_slice(&f1);
    initial.extend_from_slice(&f2[..head_len]);
    ctl.feed(initial);

    let mut got1 = vec![0u8; p1.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got1))
        .await
        .expect("record 1 timed out")
        .expect("record 1 failed");
    assert_eq!(got1, p1);

    // 最大记录帧体未完整到达：读取必须等待（此时内部需要压实缓冲以腾出整帧空间）。
    let mut tmp = [0u8; 16];
    assert!(
        timeout(Duration::from_millis(60), stream.read(&mut tmp))
            .await
            .is_err(),
        "max record partial body must block"
    );
    assert!(
        stream.transport_stats().1 == 2,
        "only record 1 should have been decrypted"
    );

    ctl.feed(f2[head_len..].to_vec());
    let mut got2 = vec![0u8; max_plain.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut got2))
        .await
        .expect("max record timed out")
        .expect("max record failed");
    assert_eq!(got2, max_plain);

    // 最大记录之后继续发送小记录，验证缓冲区复位与非ce连续性。
    ctl.feed(f3);
    let mut got3 = vec![0u8; p3.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got3))
        .await
        .expect("record after max timed out")
        .expect("record after max failed");
    assert_eq!(got3, p3);
    assert_eq!(stream.transport_stats().1, 4);
}

/// 类别 4：极小目标缓冲逐字节消费明文，零长度目标不消费字节，跨记录无重复/遗漏。
#[tokio::test]
async fn framing_small_destination_buffers_and_partial_plaintext_consumption() {
    let (mut sender, recv) = transport_pair().await;
    let p1: Vec<u8> = b"small-dest-partial-plaintext".to_vec();
    let p2 = b"second-record".to_vec();
    let f1 = encrypt_frame(&mut sender, &p1);
    let f2 = encrypt_frame(&mut sender, &p2);
    let ctl = ReaderControl::new(0);
    let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
    ctl.feed(f1);
    ctl.feed(f2);

    // 空目标读返回 0 且不得消费任何数据。
    let mut empty = [0u8; 0];
    assert_eq!(
        timeout(Duration::from_secs(1), stream.read(&mut empty))
            .await
            .expect("zero-length read timed out")
            .expect("zero-length read failed"),
        0
    );

    let mut got = Vec::new();
    let mut step_buf = [0u8; 3];
    while got.len() < p1.len() + p2.len() {
        let n = timeout(Duration::from_secs(2), stream.read(&mut step_buf))
            .await
            .expect("small destination read timed out")
            .expect("small destination read failed");
        assert!(n > 0 && n <= step_buf.len());
        got.extend_from_slice(&step_buf[..n]);
    }
    let mut expected = p1.clone();
    expected.extend_from_slice(&p2);
    assert_eq!(got, expected);

    ctl.finish();
    let mut eof_buf = [0u8; 8];
    assert_eq!(
        timeout(Duration::from_secs(1), stream.read(&mut eof_buf))
            .await
            .expect("eof read timed out")
            .expect("eof read failed"),
        0
    );
    assert_eq!(stream.transport_stats().1, 3);
}

/// 类别 5：PENDING 后由可读事件唤醒，逐片段推进且最终字节不重复、不丢失。
#[tokio::test]
async fn framing_pending_wakeup_without_duplicate_or_drop() {
    let (mut sender, recv) = transport_pair().await;
    let p1 = b"pending-wakeup-record-one".to_vec();
    let p2 = b"pending-wakeup-record-two".to_vec();
    let f1 = encrypt_frame(&mut sender, &p1);
    let f2 = encrypt_frame(&mut sender, &p2);
    let ctl = ReaderControl::new(0);
    let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
    let (wake_count, waker) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    let mut out1 = [0u8; 64];
    {
        let mut fut = Box::pin(stream.read(&mut out1));
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 0);

        ctl.feed(f1[..1].to_vec());
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 1);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

        ctl.feed(f1[1..FRAME_HEADER_LEN].to_vec());
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 2);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

        ctl.feed(f1[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 4].to_vec());
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 3);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

        ctl.feed(f1[FRAME_HEADER_LEN + 4..].to_vec());
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 4);
        let got = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected ready read, got {other:?}"),
        };
        assert_eq!(&out1[..got], p1.as_slice());
    }

    // 第二轮：先 Pending，待整帧到达后再唤醒，确保不重复上一记录尾字节。
    let mut out2 = [0u8; 64];
    {
        let mut fut = Box::pin(stream.read(&mut out2));
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        ctl.feed(f2.clone());
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 5);
        let got = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected ready read, got {other:?}"),
        };
        assert_eq!(&out2[..got], p2.as_slice());
    }
    assert_eq!(stream.transport_stats().1, 3);
}

/// 类别 6：截断帧头/帧体、非法帧类型、零长度、超长声明与非零 Close 长度均被有界拒绝。
#[tokio::test]
async fn framing_truncated_and_malformed_frames_rejected_bounded() {
    struct Case {
        name: &'static str,
        raw: Vec<u8>,
        eof: bool,
        expected_kind: io::ErrorKind,
    }

    let cases = vec![
        Case {
            name: "invalid frame type",
            raw: vec![0x99, 0x00, 0x01, 0xAA],
            eof: false,
            expected_kind: io::ErrorKind::InvalidData,
        },
        Case {
            name: "zero length transport frame",
            raw: raw_frame(FrameType::Transport as u8, 0, &[]),
            eof: false,
            expected_kind: io::ErrorKind::InvalidData,
        },
        Case {
            name: "handshake frame type in transport phase",
            raw: vec![FrameType::Handshake as u8, 0x00, 0x10],
            eof: false,
            expected_kind: io::ErrorKind::InvalidData,
        },
        Case {
            name: "oversized declared length 65535",
            raw: vec![FrameType::Transport as u8, 0xFF, 0xFF],
            eof: false,
            expected_kind: io::ErrorKind::InvalidData,
        },
        Case {
            name: "length just above max ciphertext record",
            raw: raw_frame(
                FrameType::Transport as u8,
                (MAX_CIPHERTEXT_RECORD_LEN + 1) as u16,
                &[],
            ),
            eof: false,
            expected_kind: io::ErrorKind::InvalidData,
        },
        Case {
            name: "close frame with non-zero length",
            raw: raw_frame(FrameType::Close as u8, 1, &[0xAA]),
            eof: false,
            expected_kind: io::ErrorKind::InvalidData,
        },
        Case {
            name: "truncated header 1 byte",
            raw: vec![FrameType::Transport as u8],
            eof: true,
            expected_kind: io::ErrorKind::UnexpectedEof,
        },
        Case {
            name: "truncated header 2 bytes",
            raw: vec![FrameType::Transport as u8, 0x00],
            eof: true,
            expected_kind: io::ErrorKind::UnexpectedEof,
        },
        Case {
            name: "truncated body",
            raw: {
                let mut v = raw_frame(FrameType::Transport as u8, 64, &[]);
                v.extend_from_slice(&[0u8; 5]);
                v
            },
            eof: true,
            expected_kind: io::ErrorKind::UnexpectedEof,
        },
    ];

    for case in cases {
        let (_sender, recv) = transport_pair().await;
        let ctl = ReaderControl::new(0);
        let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
        ctl.feed(case.raw);
        if case.eof {
            ctl.finish();
        }
        let mut out = [0u8; 64];
        let res = timeout(Duration::from_millis(500), stream.read(&mut out))
            .await
            .unwrap_or_else(|_| panic!("case '{}' hung", case.name));
        let err = res.expect_err(&format!("case '{}' must be rejected", case.name));
        assert_eq!(
            err.kind(),
            case.expected_kind,
            "case '{}' wrong error kind: {err}",
            case.name
        );
        // 未认证/畸形帧绝不能被当作有效明文返回。
        assert!(
            out.iter().all(|&b| b == 0),
            "case '{}' wrote output",
            case.name
        );
    }
}

/// 类别 7：空认证明文、合法 Close、畸形 Close、干净 EOF、密文损坏与 Failed 粘滞。
#[tokio::test]
async fn framing_empty_plaintext_close_eof_corruption_and_failed_sticky() {
    // 7a. 空明文记录被跳过并推进 nonce；合法 Close 与干净 EOF 均返回 Ok(0)。
    {
        let (mut sender, recv) = transport_pair().await;
        let f_empty1 = encrypt_frame(&mut sender, &[]);
        let f_empty2 = encrypt_frame(&mut sender, &[]);
        let payload = b"payload-between-empties".to_vec();
        let f_payload = encrypt_frame(&mut sender, &payload);
        let f_empty3 = encrypt_frame(&mut sender, &[]);
        let close = close_frame();

        let ctl = ReaderControl::new(0);
        let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
        let mut raw = Vec::new();
        raw.extend_from_slice(&f_empty1);
        raw.extend_from_slice(&f_empty2);
        raw.extend_from_slice(&f_payload);
        raw.extend_from_slice(&f_empty3);
        raw.extend_from_slice(&close);
        ctl.feed(raw);

        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), stream.read_exact(&mut got))
            .await
            .expect("payload after empty records timed out")
            .expect("payload after empty records failed");
        assert_eq!(got, payload);
        assert_eq!(
            stream.transport_stats().1,
            4,
            "handshake READY/ACK + 2 empty records + payload record"
        );

        let mut buf = [0u8; 16];
        assert_eq!(
            timeout(Duration::from_secs(1), stream.read(&mut buf))
                .await
                .expect("close read timed out")
                .expect("close read failed"),
            0
        );
        assert_eq!(
            stream.transport_stats().1,
            5,
            "trailing empty authenticated record followed by Close"
        );
        // Eof 状态粘滞：后续读取持续返回 Ok(0)。
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    }

    // 7b. 空明文 + 干净 EOF（无 Close 帧）不得被误判为错误。
    {
        let (mut sender, recv) = transport_pair().await;
        let f_empty = encrypt_frame(&mut sender, &[]);
        let ctl = ReaderControl::new(0);
        let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
        ctl.feed(f_empty);
        ctl.finish();
        let mut buf = [0u8; 16];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(stream.transport_stats().1, 2);
    }

    // 7c. 密文损坏（认证失败）立即进入 Failed 终态，后续合法字节也不能绕过，nonce 计数不推进。
    {
        let (mut sender, recv) = transport_pair().await;
        let p1 = b"authenticated-before-corruption".to_vec();
        let p2 = b"corrupted-record-never-return".to_vec();
        let p3 = b"must-not-be-decrypted-after-failed".to_vec();
        let f1 = encrypt_frame(&mut sender, &p1);
        let mut f2 = encrypt_frame(&mut sender, &p2);
        let f3 = encrypt_frame(&mut sender, &p3);
        let last = f2.len() - 1;
        f2[last] ^= 0x5A;

        let ctl = ReaderControl::new(0);
        let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
        let mut raw = Vec::new();
        raw.extend_from_slice(&f1);
        raw.extend_from_slice(&f2);
        raw.extend_from_slice(&f3);
        ctl.feed(raw);

        let mut got = vec![0u8; p1.len()];
        timeout(Duration::from_secs(2), stream.read_exact(&mut got))
            .await
            .expect("pre-corruption record timed out")
            .expect("pre-corruption record failed");
        assert_eq!(got, p1);
        let recv_after_p1 = stream.transport_stats().1;

        let mut buf = [0u8; 64];
        let err1 = timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .expect("corrupted record hung")
            .expect_err("corrupted ciphertext must be rejected");
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);
        assert_eq!(stream.transport_stats().1, recv_after_p1);
        assert!(buf.iter().all(|&b| b == 0));

        // 终态 Failed 粘滞：重复读取持续报错，即使缓冲区里已有后续（伪造）合法帧。
        for _ in 0..3 {
            let err = timeout(Duration::from_secs(1), stream.read(&mut buf))
                .await
                .expect("failed state read hung")
                .expect_err("Failed state must be sticky");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(stream.transport_stats().1, recv_after_p1);
    }
}

/// 类别 8：不完整帧记录期间取消读取，状态保持一致，剩余字节到达后恢复且不丢失/不重复。
#[tokio::test]
async fn framing_cancellation_during_incomplete_record_is_safe() {
    let (mut sender, recv) = transport_pair().await;
    let p1 = b"cancel-during-incomplete-record".to_vec();
    let p2 = b"next-record-after-cancel".to_vec();
    let f1 = encrypt_frame(&mut sender, &p1);
    let f2 = encrypt_frame(&mut sender, &p2);
    let ctl = ReaderControl::new(0);
    let mut stream = NoiseFramedStream::new(ctl.reader(), recv);
    let (wake_count, waker) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    // 阶段 A：仅 1 字节帧头到达，读取 Pending 后取消（drop future）。
    ctl.feed(f1[..1].to_vec());
    {
        let mut out = [0u8; 64];
        let mut fut = Box::pin(stream.read(&mut out));
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(wake_count.wakes.load(Ordering::SeqCst), 0);
    }

    // 阶段 B：帧头剩余字节 + 部分帧体到达，逐次唤醒后再次 Pending，再次取消。
    ctl.feed(f1[1..FRAME_HEADER_LEN].to_vec());
    ctl.feed(f1[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 9].to_vec());
    assert!(wake_count.wakes.load(Ordering::SeqCst) >= 1);
    {
        let mut out = [0u8; 64];
        let mut fut = Box::pin(stream.read(&mut out));
        // 第一次 poll 会继续消费已到达的字节并再次停在缺失的帧体上。
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
    }

    // 阶段 C：补齐剩余帧体后恢复读取，必须得到完整精确明文。
    ctl.feed(f1[FRAME_HEADER_LEN + 9..].to_vec());
    let mut got1 = vec![0u8; p1.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got1))
        .await
        .expect("resume after cancel timed out")
        .expect("resume after cancel failed");
    assert_eq!(got1, p1);

    // 后续记录继续正常解密，证明取消未破坏 nonce/状态。
    ctl.feed(f2);
    let mut got2 = vec![0u8; p2.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut got2))
        .await
        .expect("record after cancel timed out")
        .expect("record after cancel failed");
    assert_eq!(got2, p2);
    assert_eq!(stream.transport_stats().1, 3);
}
