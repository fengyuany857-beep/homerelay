# HomeRelay HR-06 出口防污染验证与测试报告

- 报告生成日期：2026-12-23（UTC）
- 代码基线：`17f17a7b621f8151c47a470e744880d8715eac5d`（本仓库当前基线）
- 本轮实现：域名白名单、连接/字节令牌桶限速、DNSBL 信誉自查脚本
- 工具链：`rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- 依赖：未修改 `Cargo.toml` 依赖集合；`Cargo.lock` SHA256 `4a21bb0ce37979954c70910bbf6ebd9c7336201e1a39a4d7bd494a3e846098c6`（未变）
- 声明：以下测试、构建、ELF 校验与哈希均在本工作区实际执行；未伪造数据，未声称未执行的验证。

## 1. 功能实现位置

| 功能 | 实现位置 | 说明 |
| --- | --- | --- |
| 域名白名单配置与校验 | `src/config.rs`、`src/policy.rs` | `ClientConfig.allow_domains` 默认 `[]`；`DomainAllowlist::parse` 拒绝空串、`*`、空白/非法字符、空/超长标签；`ClientConfig::validate` 启动报错。 |
| 白名单匹配与执行 | `src/policy.rs`、`src/session.rs` | `DomainAllowlist::allows` 实现精确域/子域、大小写不敏感、尾随点规范化，拒绝 `evil-example.com`、`example.com.evil.com`、IP 字面量；`OutboundPolicy::check_target_allowed` 在 DNS 解析前执行；拒绝返回 `PolicyError::Denied`（SOCKS5 `0x02 Not Allowed`）；日志经 `RateLimitedLogger` 限速。 |
| 令牌桶 | `src/ratelimit.rs` | 有界容量 `[0, capacity]`、`tokio::time::Instant` 单调时钟、`Mutex` 并发安全、常数内存；支持注入时刻的 `try_take_at` 与异步 `acquire`。 |
| 连接速率限制 | `src/config.rs`、`src/session.rs` | `max_new_connections_per_minute`（`0` = 不限）；客户端每个新业务流在读取/转发前尝试取 1 令牌，超限立即返回 SOCKS5 失败应答并限速日志，不等待。 |
| 字节速率限制 | `src/config.rs`、`src/relay.rs`、`src/session.rs` | `max_bytes_per_second`（`0` = 不限）；上下行共享同一令牌桶，`relay_bidirectional_limited` 在写入下游前异步获取令牌并支持部分写预付费记账；缓冲仍受 `relay_buffer_bytes` 上限约束。 |
| 信誉自查脚本 | `scripts/check-ip-reputation.sh` | 无 API key/秘密；查询 Spamhaus ZEN 与 Barracuda；支持参数 IP 或自动获取公网 IPv4；区分命中(exit 1)与查询失败(exit 3)；缺 `dig`/`host` 明确提示(exit 2)。 |
| 配置样例/文档 | `dist/client.toml`、`README.md` | 三项配置默认保持向后兼容，注释中给出推荐值；README 增加「出口防护」一节并明确白名单启用后 IP 直连被拒。 |

## 2. 门禁与测试结果

执行命令（均在仓库根目录）：

```bash
source /tmp/homerelay-tools/env.sh
export CARGO_NET_OFFLINE=true
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo test --locked --target x86_64-unknown-linux-musl
```

结果：

```text
cargo fmt --check                                                      -> exit 0
cargo clippy --all-targets --locked -- -D warnings                     -> exit 0
cargo test --locked                                                    -> exit 0
cargo test --locked --target x86_64-unknown-linux-musl                 -> exit 0
```

测试数对比：基线 81 项 → 本轮 **97 项**（**+16**，只增不减）。

```text
lib (src 单元测试)                                                    25 passed; 0 failed
  （基线 13 + 新增 config 4、policy 4、ratelimit 4）
tests/hr02_reliability.rs                                             10 passed; 0 failed
tests/hr03_security.rs                                                27 passed; 0 failed
tests/hr06_egress_guard.rs（新增）                                     4 passed; 0 failed
tests/hr_opt_02_framing.rs                                             8 passed; 0 failed
tests/hr_opt_03_relay.rs                                              17 passed; 0 failed
tests/integration.rs                                                   6 passed; 0 failed
doc tests                                                              0 passed; 0 failed
合计                                                                  97 passed; 0 failed
```

新增覆盖：

- 白名单单元测试：精确域、子域、大小写、尾随点放行；`evil-example.com`、`example.com.evil.com`、白名单外域名、IPv4/IPv6 字面量及域名字段 IP 拒绝；空白名单放行；非法条目配置报错。
- 集成测试：白名单启用仅放行匹配域并拒绝 IP 字面量与相似域；空数组行为不变（IP 出站仍可用）；连接超限立即拒绝且不排队；双向合计字节限速导致预期节流延迟且数据逐字节无损。
- 令牌桶单元测试：注入时间验证排空/按速率补充/容量封顶；按分钟连接桶与小数字节等待；多线程同刻并发仅成功容量次。
- 配置校验：默认值兼容；合法值解析；非法白名单条目报错；负数与溢出/超上限限速值报错。

## 3. 限速脚本与配置错误路径实测

```text
sh -n scripts/check-ip-reputation.sh                                   -> exit 0
PATH=/nonexistent /bin/sh scripts/check-ip-reputation.sh 1.2.3.4       -> exit 2（明确提示缺少 dig/host）
脚本参数校验 999.1.1.1                                                  -> exit 2（非法 IPv4）
使用受控假 dig 验证：全部未命中 exit 0；仅 zen 命中 exit 1；仅有查询失败 exit 3
```

musl 二进制配置拒绝实测（均在读取 PSK 之前失败，无秘密输出）：

```text
allow_domains = ["*.example.com"]  -> exit 1: allow_domains 条目不允许通配符 *
max_bytes_per_second = -1         -> exit 1: TOML 解析拒绝负值（期望 u64）
```

## 4. 双架构静态 musl 制品、ELF 与哈希

构建命令：

```bash
cargo build --release --locked --target armv7-unknown-linux-musleabihf
cargo build --release --locked --target x86_64-unknown-linux-musl
python3 scripts/validate-elf.py dist/homerelay-linux-armv7-musl armv7
python3 scripts/validate-elf.py dist/homerelay-linux-x86_64-musl x86_64
```

| 制品 | 字节数 | SHA256 |
| --- | ---: | --- |
| `dist/homerelay-linux-armv7-musl` | 1,427,788 | `b3ed1003f9cd9b8308a1ef79e32ec5b3d6599c40f1407444707a50714438ac96` |
| `dist/homerelay-linux-x86_64-musl` | 1,762,440 | `45e24e4b4715e592ce6a983a178c07145d4327507526aacdd55f7091242a3277` |

ELF 校验输出：

```text
OK dist/homerelay-linux-armv7-musl: ELF32 LSB EM_ARM(40) type=2 flags=0x05000400 EABI5=yes EF_ARM_ABI_FLOAT_HARD=yes PT_INTERP=no PT_DYNAMIC=no DT_NEEDED=0 STATIC=yes size=1427788
OK dist/homerelay-linux-x86_64-musl: ELF64 LSB EM_X86_64(62) type=3 flags=0x00000000 PT_INTERP=no PT_DYNAMIC=yes DT_NEEDED=0 STATIC=yes size=1762440
```

`dist/SHA256SUMS` 已按本次 `dist/` 全部 9 个受管文件重新生成并以 `sha256sum -c` 校验。

## 5. 默认行为与兼容性

- `allow_domains = []`：白名单不启用，现有私网拒绝策略、DNS 解析与 IP 直连行为完全不变。
- `max_new_connections_per_minute = 0`：不限制新业务连接速率。
- `max_bytes_per_second = 0`：不限制 relay 字节速率。
- 协议格式、认证、既有私网拒绝策略与 `ws1608/` 均未修改；未新增依赖。

## 6. 未验证项 / 限制

- QEMU ARM 用户态冒烟：**SKIPPED**（环境未找到 `qemu-arm`/`qemu-arm-static`），未执行 ARM 仿真，不冒充通过。
- ARMv7 实机（WS1608）运行、性能与 48 小时浸泡：未执行（无实机访问权限）。
- 真实住宅宽带出口与真实公网 DNSBL 连通性验证：未在本环境执行；脚本行为通过受控假 DNS 应答验证。
- `scripts/check-ip-reputation.sh` 的 DNSBL 查询仅支持 IPv4 出口；IPv6 输入会明确报错退出 2。
- 未对 `ws1608/` 目录做任何改动。
