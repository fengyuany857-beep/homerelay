# HomeRelay 测试与验证报告

> **本报告含两段性质不同的内容，请分别对待：**
> - **第 1–5 节：0.1.3（HR-06）实测记录**，由 HR-06 实现方在基线 `2c2faf8` 的源码上执行，本轮未复跑。
> - **第 6–8 节：0.1.4 修复版**——源码修复后已在云机构建机（锁定工具链 1.100.1）实测：`cargo fmt --check` 通过、clippy `-D warnings` 通过、全量 **100 项测试通过**（28+10+27+4+8+17+6，x86_64 musl 目标），双架构 musl 二进制已重建并更新 `dist/`，`--version` 输出 `homerelay 0.1.4`。ARMv7 二进制 1,427,868 字节 SHA256 `531923c37110738c6f21f268e9cbeb246613f301a33c30bdf9730e1c11e3d4ec`；x86_64 二进制 1,762,184 字节 SHA256 `4fb02b1b588a6eac43f42716477594eb84004f92fc3e8bedd5b2db74ce283e0b`。QEMU ARM 冒烟 SKIPPED（无 qemu），ARM 实机运行属 G3。

---

## 0. 基线说明（0.1.4 更正）

| 段 | 构建基线 | 说明 |
| --- | --- | --- |
| 0.1.3 二进制与第 1–5 节实测 | `d361338`（HR-06 功能提交），文档提交 `2c2faf8` | 原报告此处写 `17f17a7`，系上一版文档提交、早于 HR-06 代码，已更正 |
| 0.1.4 修复与构建 | `8af4c92`（含 `d473aa8` M1–M5 修复） | 云机构建机实测 100 项全过，双二进制已重建 |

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

`dist/SHA256SUMS` 在 0.1.3 出包时按当时 `dist/` 全部 9 个受管文件生成并校验通过。**0.1.4 修订后 `client.toml`、`README.md`、`PROTOCOL.md`、`TEST-REPORT.md` 四个文件已变，校验和不再匹配，待重建时重新生成**（见第 8 节）。

## 5. 默认行为与兼容性（0.1.3，仍适用于 0.1.4）

- `allow_domains = []`：白名单不启用，现有私网拒绝策略、DNS 解析与 IP 直连行为完全不变。
- `max_new_connections_per_minute = 0`：不限制新业务连接速率。
- `max_bytes_per_second = 0`：不限制 relay 字节速率。
- 协议格式、认证与既有私网拒绝策略未修改；0.1.3 未新增依赖。
- 0.1.4 的行为变化只有两处，均为“原先被静默接受、现在启动报错”的配置：白名单条目为 IP 字面量或单标签；任一 `*_secs` 参数为 `0` 或大于 `86400`。样例配置的默认值均在合法范围内。

## 6. 0.1.4 修复内容（源码与文档）

| 项 | 位置 | 做法 |
| --- | --- | --- |
| M1 白名单条目校验 | `src/policy.rs` `validate_domain_entry` | 拒绝 `parse::<IpAddr>()` 成功的条目；要求至少两个标签 |
| M2 超时参数上限 | `src/config.rs` `validate_common` 与两端 `validate` | 心跳/握手三参数及 `dns/connect/socks5/stream_open` 均须 `1..=86400` |
| M4 版本号 | `Cargo.toml` | `0.1.0` → `0.1.4` |
| M5 回滚保留事务记录 | `ws1608/self-heal/safe-update.sh` | `rollback` 返回验证结果，`cleanup` 仅在回滚验证健康后清除事务记录 |
| 文档对齐 | `README.md`、`dist/README.md`、`dist/PROTOCOL.md`、`dist/client.toml` | 同步 0.1.3 三项配置；限速改为“速率加突发、按明文计”；写明同一 PSK 只跑一个客户端 |

## 7. 0.1.4 测试与构建：NOT_RUN

修复环境实查结果：`which cargo rustc rustup` 均无输出，`~/.cargo`、`~/.rustup` 不存在。

| 步骤 | 状态 |
| --- | --- |
| `cargo fmt --check` | NOT_RUN |
| `cargo clippy --all-targets --locked -- -D warnings` | NOT_RUN |
| `cargo test --locked` | NOT_RUN |
| `cargo test --locked --target x86_64-unknown-linux-musl` | NOT_RUN |
| 双 musl release 重建 | NOT_RUN |
| `python3 scripts/validate-elf.py`（对现有二进制） | 已执行，OK（但校验对象是 0.1.3 二进制） |
| `bash -n ws1608/self-heal/safe-update.sh` | 已执行，通过 |
| `safe-update.sh` 回滚行为 | NOT_RUN（无 systemd 环境；`bash -n` 只验证语法） |
| `homerelay --version` 输出 `0.1.4` | NOT_RUN（未重建，现有二进制输出 `0.1.0`） |

### 测试计数（源码注解计数，非执行结果）

新增测试 3 项，注解总数 97 → **100**（未执行）：

| 文件 | 0.1.3 计数 | 0.1.4 计数 | 变化 |
| --- | ---: | ---: | --- |
| `src/config.rs` | 4 | 6 | +2（`timeout_params_out_of_range_rejected`、`server_timeout_params_out_of_range_rejected`） |
| `src/policy.rs` | 7 | 8 | +1（`allowlist_rejects_ip_literal_and_single_label_entries`） |
| 其余单元测试 | 14 | 14 | 0 |
| lib 合计 | 25 | 27 | +2 |
| `tests/hr02_reliability.rs` | 10 | 10 | 0 |
| `tests/hr03_security.rs` | 27 | 27 | 0 |
| `tests/hr06_egress_guard.rs` | 4 | 4 | 0 |
| `tests/hr_opt_02_framing.rs` | 8 | 8 | 0 |
| `tests/hr_opt_03_relay.rs` | 17 | 17 | 0 |
| `tests/integration.rs` | 6 | 6 | 0 |
| **合计** | **97** | **100** | **+3** |

## 8. 0.1.4 制品状态

`dist/` 两个二进制**未重建**，仍是 0.1.3 构建产物，不包含 0.1.4 源码修复：

| 制品 | 字节数 | SHA256（0.1.3，待重建） |
| --- | ---: | --- |
| `dist/homerelay-linux-armv7-musl` | 1,427,788 | `b3ed1003f9cd9b8308a1ef79e32ec5b3d6599c40f1407444707a50714438ac96` |
| `dist/homerelay-linux-x86_64-musl` | 1,762,440 | `45e24e4b4715e592ce6a983a178c07145d4327507526aacdd55f7091242a3277` |

`dist/SHA256SUMS` 未重新生成：本轮修改了 `dist/client.toml`、`dist/README.md`、`dist/PROTOCOL.md`、`dist/TEST-REPORT.md`，这四个文件的校验和已不匹配；重建时应由 `scripts/build-and-verify.sh` 一并重算。

**重建前必须处理**：`Cargo.toml` 的 `version` 已改为 `0.1.4`，但 `Cargo.lock` 中 `homerelay` 包的版本仍是 `0.1.0`，`--locked` 构建会因锁文件与清单不一致而失败。重建时需先 `cargo update -p homerelay --offline`（或等价地只改锁文件里该包的 `version` 行）再构建。

## 9. 未验证项 / 限制（承 0.1.3，0.1.4 部分见第 7–8 节）

- QEMU ARM 用户态冒烟：**SKIPPED**（环境未找到 `qemu-arm`/`qemu-arm-static`），未执行 ARM 仿真，不冒充通过。
- ARMv7 实机（WS1608）运行、性能与 48 小时浸泡：未执行（无实机访问权限）。
- 真实住宅宽带出口与真实公网 DNSBL 连通性验证：未在本环境执行；脚本行为通过受控假 DNS 应答验证。
- `scripts/check-ip-reputation.sh` 的 DNSBL 查询仅支持 IPv4 出口；IPv6 输入会明确报错退出 2。
- 0.1.3 未对 `ws1608/` 目录做改动；0.1.4 只改了 `ws1608/self-heal/safe-update.sh` 的回滚清理逻辑，`bash -n` 通过，行为未在真实 systemd 环境执行。
