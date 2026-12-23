# HomeRelay 工程验证与验收报告

## 1. 门禁总览

| 门禁 | 范围 | 状态 | 说明 |
| --- | --- | --- | --- |
| **G1** | 源码实现与原生功能/安全测试 | **证据已齐、待验收方确认** | 钉版 Rust 1.100.1、`Cargo.lock --locked` 校验、`cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings` 与 x86_64 musl 目标 56 项测试全部通过（退出码 0）。 |
| **G2** | 双架构静态 musl 交叉编译制品与 ELF 校验 | **证据已齐、待验收方确认** | `build-and-verify.sh` 完整运行退出码 0，`dist/` 已产出 ARMv7 与 x86_64 静态 musl 二进制；`validate-elf.py` 逐项判定静态链接、无 `PT_INTERP`、无 `DT_NEEDED`，`SHA256SUMS` 可在 `dist/` 内 `sha256sum -c` 全 OK。 |
| **G3** | WS1608 实机运行、RSS ≤ 15 MB、LED 与 48 小时浸泡 | **PENDING** | 当前无物理 Xunlei OneCloud WS1608 实机访问权限；x86_64 本机回环数据不得冒充 WS1608 实机数据；ARM QEMU 冒烟因缺少 `qemu-arm` 明确 `SKIPPED`。待实机部署后验证。 |
| **G4** | 真实住宅宽带出口验证（云直连 / 家直连 / 云经家） | **PENDING** | 当前无外部云服务器与真实家宽设备访问权限，待实机与真实网络环境部署后验证。 |

> **声明**：本报告严格基于当前工作区实测输出，未伪造编译通过记录、性能数据、测试通过结果、二进制哈希或实机部署状态。x86_64 本机回环指标仅作宿主参考，**不是 WS1608 实机结果**。

## 2. 执行环境与实测命令

执行时间：2026-12-23（UTC）

```text
宿主机: Linux x86_64（本机数据，非 WS1608）
工具链: rustc 1.100.1 (20ddd0171 2026-11-25)
        cargo 1.100.1 (3acc79c0c 2026-11-05)
        rustup 1.29.4，已安装目标: armv7-unknown-linux-musleabihf、x86_64-unknown-linux-musl
工具链位置: 用户目录 /tmp/homerelay-rust（未改系统配置；对应 rust-toolchain.toml 钉版）
校验工具: python3 3.12.3 + homerelay/scripts/validate-elf.py、file-5.45
QEMU: 未安装 qemu-arm / qemu-arm-static（步骤 7 明确 SKIPPED）
构建命令环境: CARGO_NET_OFFLINE=true，使用本地已缓存 crates 与 --locked
```

完整门禁命令与退出码：

```bash
cd /var/lib/mach-worker/workspaces/homerelay-hr05-a1
source /tmp/homerelay-tools/env.sh
export CARGO_NET_OFFLINE=true
bash homerelay/scripts/build-and-verify.sh
# 干净状态完整运行退出码: 0；更新 dist 文档/配置后再次完整运行确认退出码: 0
# （以下输出关键值以最终完整运行日志为准）
```

补充显式单项退出码复核（源文件未改动，增量执行）：

```text
cargo fmt --check                                                      -> exit 0
cargo clippy --all-targets --locked -- -D warnings                     -> exit 0
cargo test --locked --target x86_64-unknown-linux-musl                 -> exit 0 (56 passed, 0 failed)
cargo build --release --locked --target armv7-unknown-linux-musleabihf -> exit 0
cargo build --release --locked --target x86_64-unknown-linux-musl      -> exit 0
```

## 3. HR-01..HR-05 各票结果

| 票号 | 基线提交 | 主要结果 |
| --- | --- | --- |
| **HR-01** | `e96a5d1` | 钉版 Rust 1.100.1（`homerelay/rust-toolchain.toml`），锁定 `Cargo.lock`，`snow` 启用 `use-getrandom`，建立 `fmt`/`clippy` 基线。 |
| **HR-02** | `fe9e167` | 心跳看门狗、有界控制/准入超时、按 generation 隔离的指标更新、断线重连可靠性；新增 `tests/hr02_reliability.rs` 10 项测试。 |
| **HR-03** | `c92cdda` | 安全与协议回归加固；新增 `tests/hr03_security.rs` 27 项测试（Noise/READY 绑定、重放、帧上限、策略拒绝、地址映射等）。 |
| **HR-04** | `d118cf0` | 构建/发布门禁加固：校验吞错修复、强制 `--locked`、`scripts/validate-elf.py` ELF 属性判定、依赖树审计、QEMU 缺失明确 `SKIPPED`、`scripts/measure-profiles.*` 双 profile 与 x86 本机实测、故意失败例非零退出；产出初版双静态制品。 |
| **HR-05**（本票） | 基线 `d118cf0` | 干净状态完整重跑 `build-and-verify.sh`（exit 0）；产出并校验双静态二进制（哈希与 HR-04 一致）；补齐并更新 `dist/` 打包文件、README、TEST-REPORT、SHA256SUMS；未改 `homerelay/src/**`、`homerelay/tests/**`、`homerelay/scripts/**`、`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`。 |

## 4. 测试构成与结果（56 项）

```text
running 13 tests (lib unit tests: heartbeat 6 + protocol 2 + metrics 2 + policy 3)
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
running 10 tests (tests/hr02_reliability.rs)
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.82s
running 27 tests (tests/hr03_security.rs)
test result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.99s
running 6 tests (tests/integration.rs)
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.29s
doc tests: 0 passed; 0 failed
```

| 测试目标/文件 | 数量 | 结果 |
| --- | --- | --- |
| `src` 单元测试（`heartbeat.rs` 6、`protocol.rs` 2、`metrics.rs` 2、`policy.rs` 3） | 13 | 13 passed, 0 failed |
| `tests/hr02_reliability.rs` | 10 | 10 passed, 0 failed |
| `tests/hr03_security.rs` | 27 | 27 passed, 0 failed |
| `tests/integration.rs` | 6 | 6 passed, 0 failed |
| **合计** | **56** | **56 passed, 0 failed（无回归）** |

依赖审计（`cargo tree --locked`）：ARMv7 目标 92 个唯一 crate、x86_64 musl 目标 94 个唯一 crate，均无 `openssl-sys`/`openssl`/`ring`/`aws-lc-rs`/`aws-lc-sys`/`cc`/`cmake`/`bindgen`/`pkg-config`/`native-tls`/`libz-sys` 等原生构建依赖。

## 5. 双架构静态制品与 ELF 判定

| 制品 | 字节数 | SHA256 |
| --- | --- | --- |
| `dist/homerelay-linux-armv7-musl` | 1,399,484 | `434bd23ebaeb8ad2b2caaffbd1c6a89035fd614a8cbcd58073c25c7ed5625d05` |
| `dist/homerelay-linux-x86_64-musl` | 1,736,616 | `2629f12d59073a7a6881eb2ad83bb5c28db1413b6015e310b3f5a77df67b73c4` |

与 HR-04 记录对比：**字节数与 SHA256 均与 HR-04 制品完全一致**，无差异。

ELF 判定摘录（来自 `validate-elf.py` 与 `file`）：

```text
homerelay-linux-armv7-musl: ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), statically linked, stripped
OK dist/homerelay-linux-armv7-musl: ELF32 LSB EM_ARM(40) type=2 flags=0x05000400 EABI5=yes EF_ARM_ABI_FLOAT_HARD=yes PT_INTERP=no PT_DYNAMIC=no DT_NEEDED=0 STATIC=yes size=1399484
bytes=1399484

homerelay-linux-x86_64-musl: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped
OK dist/homerelay-linux-x86_64-musl: ELF64 LSB EM_X86_64(62) type=3 flags=0x00000000 PT_INTERP=no PT_DYNAMIC=yes DT_NEEDED=0 STATIC=yes size=1736616
bytes=1736616
```

`SHA256SUMS` 复核（在 `dist/` 内执行）：

```bash
cd /var/lib/mach-worker/workspaces/homerelay-hr05-a1/dist
sha256sum -c SHA256SUMS
# 退出码: 0，9 项打包文件全部 OK（含上述双二进制；SHA256SUMS 自身按惯例不包含在内）
```

## 6. QEMU ARM 用户态冒烟（明确 SKIPPED）

```text
=== 7. QEMU ARM 用户态冒烟（仿真；缺失时明确跳过、不冒充通过） ===
SKIPPED（仿真冒烟）：未找到 qemu-arm 或 qemu-arm-static；未执行 ARM 用户态仿真，不冒充通过。
```

未运行任何 ARM 仿真，也未以 x86 数据冒充 ARM 或 WS1608 实机通过。

## 7. 双 profile 体积与 x86_64 本机运行指标

> **重要标注**：以下全部为 **x86_64-unknown-linux-musl 宿主机回环实测，非 WS1608 实机数据**。测试夹具仅绑定回环地址，PSK 为临时目录中的明显测试专用占位值（非生产密钥），不得作为 G3 实机验收结果。

双 profile 二进制体积（`os.path.getsize`，x86_64 musl）：

```text
debug   bytes=8,778,720  MiB=8.372
release bytes=1,736,616  MiB=1.656
```

release client 本机回环实测关键输出：

```text
idle:     duration_s=10.04; samples=100; rss_min=1814528 rss_median=1814528 rss_max=1814528 rss_final=1814528; cpu_ticks=0 cpu_percent_single_core=0.00
transfer: 16 MiB single SOCKS5 stream via loopback echo, concurrent send/recv; duration_s=0.820;
          throughput_MiB_s=19.51; throughput_MB_s=20.46; samples=41;
          rss_min=1835008 rss_median=1871872 rss_max=1986560; cpu_percent_single_core=110.95
latency:  64B request/response via loopback echo, warmup=5 n=100;
          min_ms=0.213; mean_ms=0.276; median_ms=0.270; p95_ms=0.334; max_ms=0.373
reconnect: SIGKILL server -> 0.2s 后同端口重启；gen_before=1; gen_after=2;
          kill_to_ready_ms=1140.6; restart_to_ready_ms=939.2; new_socks_request_ok=yes;
          reconnect_attempts=2; reconnect_successes=2
rss_target: target_bytes=15000000; idle_rss_max=1814528; transfer_rss_max=1986560;
          idle_within_target=yes; transfer_within_target=yes
```

说明：x86_64 本机空闲 RSS 最大值 1,814,528 B、单流传输 RSS 最大值 1,986,560 B，均低于目标 15,000,000 B；该结果仅证明宿主环境本机行为，**G3 的 WS1608 实机 RSS/48 小时浸泡仍为 PENDING**。

## 8. 故意失败非零退出证明摘要

HR-04 已独立验证门禁脚本对校验错误、锁文件不一致、ELF 属性不符、依赖审计失败等场景返回非零退出；HR-05 在最终制品上再次复核以下故意失败例，均非零退出（未弱化任何校验）：

```text
# 1) 将 ARM 制品按 x86_64 校验
python3 homerelay/scripts/validate-elf.py dist/homerelay-linux-armv7-musl x86_64
ERROR: x86_64 制品必须为 ELF64，实际 EI_CLASS=1
exit=1

# 2) 将 x86_64 制品按 armv7 校验
python3 homerelay/scripts/validate-elf.py dist/homerelay-linux-x86_64-musl armv7
ERROR: ARM 制品必须为 ELF32，实际 EI_CLASS=2
exit=1

# 3) 对动态链接系统二进制 /bin/true 执行静态 ELF 校验
python3 homerelay/scripts/validate-elf.py /bin/true x86_64
ERROR: 发现 PT_INTERP 动态解释器，不是静态链接
exit=1

# 4) 篡改制品字节后核对 SHA256SUMS（临时副本）
sha256sum -c SHA256SUMS
homerelay-linux-armv7-musl: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit=1
```

## 9. 源码侧核查（只核查、未改动）

- `homerelay/rust-toolchain.toml`：`channel = "1.100.1"`，目标含 `armv7-unknown-linux-musleabihf` 与 `x86_64-unknown-linux-musl`；
- `homerelay/Cargo.lock`：存在且 `cargo metadata --locked` 通过；
- 完整测试：`homerelay/tests/hr02_reliability.rs`、`hr03_security.rs`、`integration.rs` 与 `src` 单元测试合计 56 项；
- 可复现脚本：`homerelay/scripts/build-and-verify.sh`、`validate-elf.py`、`measure-profiles.sh`、`measure-profiles.py` 均在仓；
- HR-05 未修改 `homerelay/src/**`、`homerelay/tests/**`、`homerelay/scripts/**`、`homerelay/Cargo.toml`、`homerelay/Cargo.lock`、`homerelay/rust-toolchain.toml`；`PROTOCOL.md` 已核对与当前实现一致，未改动。

## 10. 未决项与解除条件

1. **G3（PENDING）**：将 `dist/homerelay-linux-armv7-musl`、`client.toml` 与 `homerelay-client.service` 部署至真实 WS1608，核对 `/sys/class/leds` 路径与权限，按 `README.md` 第 10 节执行 48 小时可靠性浸泡，实测 `VmRSS <= 15,000,000` 字节、LED 状态与断线重连行为。
2. **G4（PENDING）**：在真实云服务器与住宅宽带环境分别采集云直连、家庭直连、经 HomeRelay（`curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me`）三组出口 IP 证据。
