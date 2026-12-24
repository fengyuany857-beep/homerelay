# HomeRelay v1 线协议与安全设计规范

## 1. 协议分层

```text
应用 TCP 流 (SOCKS5 client)
  └─ yamux 0.13 多路复用 (16 业务流 + 1 控制流 = 17 总流, 5 MiB 总接收窗口上限)
       └─ HomeRelay 二进制分帧 (1B Type + 2B BE Length + Payload, 明文上限 16 KiB)
            └─ Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s (snow 0.10 纯 Rust resolver)
                 └─ 单条出站 TCP 隧道 (家庭 WS1608 -> 云端 0.0.0.0:7000)
```

## 2. 身份绑定与密码学握手

- **Noise 模式**: `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`
- **Prologue（协议/版本绑定）**:
  `HomeRelay/v1/Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`
- **PSK 要求**:
  - 必须为操作系统 CSPRNG（`getrandom`）生成的 32 字节随机密钥（64 位十六进制存储于权限 `0600` 的本地文件）。
  - 拒绝空值、占位符（如 `CHANGEME`/`REPLACE`/`EXAMPLE`/`TODO`/`YOUR_PSK`）、非法十六进制及全相同字节的退化密钥。
  - 绝不在日志、错误信息或状态端点输出密钥材料。
- **握手消息流**:
  1. 客户端（Initiator）-> 服务端（Responder）：`FrameType::Handshake (0x01)`，负载为 Noise `-> e`（新鲜临时 Curve25519 公钥）。
  2. 服务端校验 `ReplayCache`（有界 512 条记录）拒绝重复的初始临时公钥，避免重放消息干扰系统。
  3. 服务端 -> 客户端：`FrameType::Handshake (0x01)`，负载为 Noise `<- e, ee`。
  4. 双方进入 `TransportState`，此时**尚未**将服务端会话发布为 `READY`。
- **认证后 READY / READY_ACK 确认**:
  1. 服务端生成 16 字节随机 `challenge_nonce`，通过加密 `FrameType::Transport (0x02)` 发送：
     `[MSG_READY(0x10), VERSION(0x01), challenge_nonce(16)]`。
  2. 客户端解密校验版本后，基于 Noise `handshake_hash` 与 `challenge_nonce` 计算 16 字节绑定摘要 `bind_tag`，回送：
     `[MSG_READY_ACK(0x11), VERSION(0x01), challenge_nonce(16), bind_tag(16)]`。
  3. 服务端校验 `nonce` 与 `bind_tag` 完全一致后，才会递增单调 `generation`、替换旧会话并对外发布 `READY`。任何未完成或失败的握手绝不会顶掉健康活跃会话。

## 3. 二进制分帧规范

所有 TCP 数据均按大端序分帧：

| 字段 | 长度 | 说明 |
| --- | --- | --- |
| `type` | 1 字节 | `0x01` Handshake、`0x02` Transport、`0x03` Close |
| `length` | 2 字节（BE） | 后续负载字节数 |
| `payload` | `length` 字节 | 帧负载 |

严格边界限制（在内存分配前校验）：
- `Handshake` 帧上限：`1024` 字节；禁止零长度。
- `Transport` 明文上限：`16384` 字节（16 KiB）。
- `Transport` 密文上限：`16384 + 16 = 16400` 字节（含 ChaChaPoly AEAD 16 字节标签）。
- `Close` 帧长度必须为 `0`。
- 任何阶段错位（例如在 `Transport` 阶段收到 `Handshake`）、非法类型、超长、零长度、截断帧、AEAD 验签失败或不确定写入失败，均立即将流标记为 `Failed` 并关闭整个会话，绝不重试单条加密记录。

## 4. yamux 子流协议

- **控制流（保留 1 条）**:
  - 服务端建立 yamux 会话后主动打开，首字节写入 `MSG_STREAM_KIND_CONTROL (0x01)`。
  - 心跳帧固定 9 字节：`[kind(1), seq(8 BE)]`，其中 `MSG_CTRL_PING = 0x20`、`MSG_CTRL_PONG = 0x21`。
  - 心跳周期 `15s`，响应截止时间 `10s`。超时或序列号不匹配则立即销毁会话、取消子流并触发重连。
  - 客户端要求 PING 序号从 `1` 起严格递增，重复或回退视为重放并关闭会话。
- **业务代理流（最多 16 条）**:
  - 服务端收到回环 SOCKS5 `CONNECT` 请求后（绝不在云端解析域名），打开一条 yamux 流并写入：
    `[MSG_STREAM_KIND_PROXY(0x02), len(2 BE), atyp(1), dst_addr, dst_port(2 BE)]`。
  - 家庭客户端在本地完成 DNS 解析（受 `max_dns_jobs` 与 `dns_timeout_secs` 限制），校验证明**所有**解析结果均符合出站策略后，直接连接已批准 IP。
  - 家庭客户端回送：`[rep(1), atyp(1), bind_addr, bind_port(2 BE)]`。服务端收到后再向应用端回送 SOCKS5 应答；仅当 `rep == 0x00` 时启动每方向 8 KiB 缓冲的双向转发。

### 4.1 出口防污染策略（0.1.3 起，默认关闭）

以下三项均为家庭端本地策略，**不改变线协议**；服务端与客户端无需同时升级。

- **域名白名单 `allow_domains`**（默认 `[]` = 不启用）：非空时，客户端在 DNS 解析之前按业务流携带的目标域名判定。条目规范化为小写并去掉一个尾随点；匹配精确域名或以 `<条目>.` 为前缀的子域。启用后 `ATYP_IPV4`/`ATYP_IPV6` 目标以及域名字段可解析为 IP 字面量的目标一律拒绝，应答 `rep = 0x02`（与既有策略拒绝一致）。条目须为 ASCII、字符集 `[A-Za-z0-9-]`、标签 `1..=63` 字节、至少两个标签，且不能是 IP 字面量；违反者启动报错。
- **连接速率 `max_new_connections_per_minute`**（默认 `0` = 不限）：每个新业务流在读取目标头之前取一个令牌，桶容量与每分钟补充数均为 `N`（允许 `N` 的突发）。取不到立即回 `rep = 0x01`，不排队。
- **字节速率 `max_bytes_per_second`**（默认 `0` = 不限）：relay 两个方向共享一个令牌桶，容量与每秒补充数均为 `N` 字节；按**明文负载**计，不含分帧、AEAD 标签与 yamux 头。被限速的流只放慢，不丢数据。
- 白名单判定与既有私网拒绝是先后两层：域名先过白名单，解析结果再全部过 IP 策略。

## 5. 会话生命周期与安全重连边界

- 保守的会话轮换阈值：`MAX_SESSION_MESSAGES = 2^30` 条消息或 `MAX_SESSION_AGE = 24h`，远低于 64 位 ChaChaPoly nonce 上限；到期主动触发重连并生成全新的临时密钥对。
- 重连退避：`1s -> 2s -> 5s -> 10s -> 20s -> 30s`（带 ±20% 随机抖动），仅在会话稳定运行超过 `60s` 后才重置退避。
- 每次会话拥有唯一单调递增的 `generation`；旧会话退出清理时仅在 `active.generation == my_generation` 时清空槽位，避免竞态误清。
- 服务端同一时刻只保留一个已确认会话：新客户端完成 READY_ACK 后立刻取消旧会话及其业务流。**同一 PSK 同一时间只应运行一个客户端。**
- 超时参数（心跳、握手、DNS、连接、SOCKS5、流打开）取值 `1..=86400` 秒，越界启动报错，避免会话循环的期限加法溢出或看门狗失效。

## 6. 威胁模型与本地信任边界

- **PSK 并不能让公网端口隐身**：端口 `7000/tcp` 仍可被扫描器探测或遭遇 TCP 连接洪水，因此服务端设置了 `max_unauth_conns = 8`、`handshake_timeout = 10s` 和 5 秒节流的拒绝日志。
- **回环不是多用户隔离**：`127.0.0.1:1080` 允许同机任意本地进程访问；若云主机存在多用户，应启用 `socks5_auth`（RFC 1929 用户名/密码）并以独立无特权账号运行。
- **DNS/DoH 绕过边界**：HomeRelay 仅保证经 SOCKS5 `hostname` 传入的域名只在家庭端解析，无法阻止浏览器或应用自行发起直连 DNS/DoH 或绕过代理。
- **出站安全边界**：默认拒绝回环、RFC 1918 私网、CGNAT、链路本地、未指定、组播、保留地址、常见云元数据（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`）以及所有对应的 IPv4-mapped IPv6 地址，防止访问家庭路由器管理页与 DNS 重绑定。

## 7. WS1608 资源预算估算（待实机测量验证）

- Tokio 工作线程栈：2 线程（Linux musl 默认栈较小，实际以 `/proc/<pid>/status` 实测为准）
- yamux 总接收窗口上限：`5 MiB`（满足 `yamux 0.13` 最小要求 `17 * 256 KiB = 4.25 MiB`）
- 业务转发缓冲：16 流 × 2 方向 × 8 KiB = `256 KiB`
- Noise 帧缓冲：单会话固定预分配约 `64 KiB`
- **注意**：接收窗口上限不等于进程 RSS 上限。实机 RSS `<= 15,000,000` 字节及峰值 RSS 必须在 WS1608 目标机上通过 G3 门禁实测确认。
