# HomeRelay 工程验证与验收报告（候选最终修订）

- 报告生成日期：2026-12-23（UTC）
- 候选代码/测试修订：`29a422023fbc72d476f943f33b0fcadfada7fc8d`（`29a4220`，包含 HR-OPT-01/02/03 修复与回归测试）
- 候选打包修订：包含本文件的最终打包提交（短哈希见发布包文件名 `release/HomeRelay-<hash>-opt.zip` 与工作区 `state/PROGRESS.md`）
- 实际工作区：`/var/lib/mach-worker/workspaces/homerelay-opt-ds3/`（上一票只读产物自 `homerelay-opt-ds2/` 复制）
- 声明：本轮所有候选构建、测试、ELF 与基准结果均在本工作区实际执行并保存日志；未伪造数据、未降低门禁，未修改 gateway/routing/守护进程/systemd/防火墙或真实设备。**历史基线证据与候选结果在下文分开列出，不混用。**

## 1. 门禁总览（G1–G4）

| 门禁 | 范围 | 候选最终状态 | 说明 |
| --- | --- | --- | --- |
| **G1** | 源码实现与原生功能/安全/回归测试 | **PASS（证据齐全，待 Muse 验收）** | 钉版 Rust 1.100.1、`Cargo.lock --locked`、`cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings`、x86_64 musl 目标 **81 passed / 0 failed** 全部退出码 0。 |
| **G2** | 双架构静态 musl 交叉编译制品与严格 ELF 校验 | **PASS（证据齐全，待 Muse 验收）** | `build-and-verify.sh` 最终完整运行退出码 0；ARMv7 与 x86_64 静态 musl 二进制重建完成；`validate-elf.py` 校验 ARM EABI5 hard-float、双二进制无 `PT_INTERP`/无 `DT_NEEDED`；产物哈希已写入 `SHA256SUMS` 并校验通过。 |
| **G3** | WS1608 实机运行、RSS ≤ 15 MB、LED 与 48 小时浸泡 | **PENDING** | 无物理 Xunlei OneCloud WS1608 实机访问权限；x86_64 回环数据与 QEMU（本轮缺失，`SKIPPED`）均不能冒充 G3 结果。 |
| **G4** | 真实住宅宽带出口验证（云直连 / 家直连 / 云经家） | **PENDING** | 无外部云服务器与真实家宽设备访问权限，待实机部署后采集三组出口证据。 |

## 2. 历史基线证据 vs 候选结果（严格区分）

### 2.1 历史基线证据（只读对照，不是候选结果）

- 基线输入包 `HomeRelay-cfbb71c.zip`（SHA256 `6c526d80629cc56589256e58c15e32cc0d19f0f3a4b37f77bd5f1428473481f6`）只读保留在 `baseline/HomeRelay/`，未改动。
- 基线历史报告声明 56 项原生测试通过；上一票已在基线源码上复跑 `cargo test --locked --target x86_64-unknown-linux-musl` 得到 56 passed（日志：`state/logs/hr-opt-02-baseline-tests.log`）。该数字仅代表基线 `cfbb71c`，**不是候选最终结果**。
- 基线旧制品（历史）：
  - ARMv7：1,399,484 字节，SHA256 `434bd23ebaeb8ad2b2caaffbd1c6a89035fd614a8cbcd58073c25c7ed5625d05`
  - x86_64：1,736,616 字节，SHA256 `2629f12d59073a7a6881eb2ad83bb5c28db1413b6015e310b3f5a77df67b73c4`
- 这些基线制品/测试报告是历史证据，**未**在候选发布包中冒充新制品；候选双二进制已由最终源码重新构建并独立校验。

### 2.2 候选最终结果（本票实测）

- 初始候选 33 文件（相对基线删旧二进制，改 `Cargo.toml`、`src/relay.rs`、`src/io_adapter.rs`、`dist/SHA256SUMS`）在独立 Git 仓库 `candidate/` 中解出建仓，初始提交 `7a34f6c`。
- 候选修复提交链：
  - `4b457ae` HR-OPT-01 编译修复（`src/io_adapter.rs`）
  - `3e61dbe` HR-OPT-02 分帧回归测试（`tests/hr_opt_02_framing.rs`）
  - `664f5c0` HR-OPT-03A flush/半关闭/错误传播修复与测试
  - `ebc8a11` HR-OPT-03B 计数器取消安全与有界时间发布修复与测试
  - `29a4220` HR-OPT-03C LED 活动与统计阈值解耦修复与测试（最终代码/测试修订）
  - `b72d654` HR-OPT-04 可复现基准脚本入库
  - `be2e71e` 构建脚本支持独立 `CARGO_TARGET_DIR` 与离线复用已安装目标
  - 最终文档/制品打包提交：见发布包文件名与 `state/PROGRESS.md`（包含本报告与 `dist/SHA256SUMS`）
- 候选最终测试：**81 passed / 0 failed**（见第 4、6 节）。
- 候选最终双二进制：见第 5 节（ARMv7 1,412,476 字节 / x86_64 1,746,216 字节）。

## 3. 执行环境与门禁命令/退出码

```text
宿主机: Linux x86_64（4 vCPU 容器，本机数据，非 WS1608）
工具链: rustc 1.100.1 (20ddd0171 2026-11-25)
        cargo 1.100.1 (3acc79c0c 2026-11-05)
        rustup 1.29.4；已安装目标: armv7-unknown-linux-musleabihf、x86_64-unknown-linux-musl、x86_64-unknown-linux-gnu
工具链路径: /tmp/homerelay-rust（由 /tmp/homerelay-tools/env.sh 加载，rust-toolchain.toml 钉版 1.100.1）
构建环境: CARGO_NET_OFFLINE=true；CARGO_TARGET_DIR=/var/lib/mach-worker/workspaces/homerelay-opt-ds3/target-candidate-final
QEMU: 未安装 qemu-arm / qemu-arm-static（步骤 7 明确 SKIPPED）
```

完整门禁脚本（最终运行退出码 **0**，日志 `state/logs/hr-opt-05-build-verify.log`）：

```bash
cd /var/lib/mach-worker/workspaces/homerelay-opt-ds3/candidate/HomeRelay/homerelay
source /tmp/homerelay-tools/env.sh
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR=/var/lib/mach-worker/workspaces/homerelay-opt-ds3/target-candidate-final
bash scripts/build-and-verify.sh   # exit 0
```

显式单项复核退出码（日志 `state/logs/hr-opt-05-gates-explicit.log`）：

```text
cargo fmt --check                                                      -> exit 0
cargo clippy --all-targets --locked -- -D warnings                     -> exit 0
cargo test --locked --target x86_64-unknown-linux-musl                 -> exit 0 (81 passed, 0 failed)
cargo build --release --locked --target armv7-unknown-linux-musleabihf -> exit 0
cargo build --release --locked --target x86_64-unknown-linux-musl      -> exit 0
cargo tree --locked --target armv7-unknown-linux-musleabihf            -> exit 0 (92 unique crates, 无原生构建依赖)
cargo tree --locked --target x86_64-unknown-linux-musl                 -> exit 0 (94 unique crates, 无原生构建依赖)
python3 scripts/validate-elf.py ../dist/homerelay-linux-armv7-musl armv7   -> exit 0
python3 scripts/validate-elf.py ../dist/homerelay-linux-x86_64-musl x86_64 -> exit 0
```

## 4. HR-OPT-01/02/03 发现与修复（文件引用与证据）

| 票号 | 提交 | 涉及文件 | 发现与修复 | 验证测试/结果 |
| --- | --- | --- | --- | --- |
| HR-OPT-01 | `4b457ae` | `homerelay/src/io_adapter.rs` | 候选 `poll_fill_rx(&mut self, &mut S, ...)` 在 `this.poll_fill_rx(&mut this.inner, ...)` 产生重叠可变借用；移除冗余 `inner` 参数改为轮询 `self.inner`，保留固定大小接收缓冲与 compaction，无 unsafe/额外堆分配。 | `cargo check --locked` exit 0；后续全量测试通过。 |
| HR-OPT-02 | `3e61dbe` | `homerelay/tests/hr_opt_02_framing.rs` | 新增 8 项分帧回归：碎片化头/体、合并记录+部分后继、最大记录与满容量 compaction、小目标缓冲/部分明文消费、pending 后唤醒不重不漏、截断/非法帧类型与长度、空明文/正常 close/畸形 close/干净 EOF/密文损坏/终态 Failed、未完整记录取消。 | `--test hr_opt_02_framing` 8 passed（最终全量 81 中仍全过）。 |
| HR-OPT-03A | `664f5c0` | `homerelay/src/relay.rs` | 候选移除每块 flush 在 `NoiseFramedStream` 部分写/Pending + 无 EOF 交互场景下会挂起；恢复每块 `flush().await?` 与 EOF 前 flush/shutdown 错误传播；双向改为 `select!`，正常 EOF 保留 TCP 半关闭，任一方向错误立即取消另一方向。 | `tests/hr_opt_03_relay.rs` 中 03a 共 8 项全过（含原失败例、绕过例、合法半关闭/背压/并发对照）。 |
| HR-OPT-03B | `ebc8a11` | `homerelay/src/relay.rs`、`homerelay/src/metrics.rs` | 明确 `bytes_up/down` 语义（目标 `AsyncWrite` 实际接受明文，每次 `poll_write` 实收字节计一次、部分写/取消/丢弃不重不漏）；`DirectionAccounting` Drop 兜底提交；64 KiB 阈值或 250 ms 有界时间发布（含阻塞期间 pinned timer）；用循环 `write` 按实收字节计数替代 `write_all` 盲计。 | `hr_opt_03_relay` 中 03b 共 6 项全过（低速长连接有界发布、阈值边界、取消/部分写无重复、正常 EOF 精确）。 |
| HR-OPT-03C | `29a4220` | `homerelay/src/relay.rs`、`homerelay/src/led.rs` | LED 活动标记与 64 KiB 统计阈值解耦：每成功接受字节调用 `mark_activity`；`led.rs` 以原子 compare-exchange 限频 250 ms 刷新、保持 1500 ms 窗口，sysfs 仅在亮/灭变化时写，真实空闲熄灭。 | `hr_opt_03_relay` 中 03c 共 3 项全过（连续低速、跨重连重叠低速、空闲/重连无冗余写）。 |

## 5. 候选最终制品、ELF 与哈希

| 制品 | 字节数 | SHA256 |
| --- | ---: | --- |
| `dist/homerelay-linux-armv7-musl` | 1,412,476 | `a586b308f8cd29e7f4afdd90c54a7d55f8591cbf69c454f536d51a08d6272dd7` |
| `dist/homerelay-linux-x86_64-musl` | 1,746,216 | `d15026b50e7eddd45ca728adb250d322251263a6555e52c7c0a9db110cdd4514` |

与 HR-OPT-04 基准 D 档二进制字节数/SHA256 完全一致（同源码 `29a4220`、同工具链、同锁定依赖、确定性重建）。

ELF 判定（`validate-elf.py` + `file`）：

```text
homerelay-linux-armv7-musl: ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), statically linked, stripped
OK .../dist/homerelay-linux-armv7-musl: ELF32 LSB EM_ARM(40) type=2 flags=0x05000400 EABI5=yes EF_ARM_ABI_FLOAT_HARD=yes PT_INTERP=no PT_DYNAMIC=no DT_NEEDED=0 STATIC=yes size=1412476

homerelay-linux-x86_64-musl: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped
OK .../dist/homerelay-linux-x86_64-musl: ELF64 LSB EM_X86_64(62) type=3 flags=0x00000000 PT_INTERP=no PT_DYNAMIC=yes DT_NEEDED=0 STATIC=yes size=1746216
```

依赖锁与审计：

- `Cargo.lock` SHA256：`4a21bb0ce37979954c70910bbf6ebd9c7336201e1a39a4d7bd494a3e846098c6`（与 HR-OPT-04 四档一致）。
- `cargo tree --locked`：ARMv7 92 个、x86_64 musl 94 个唯一 crate，均无 `openssl-sys`/`openssl`/`ring`/`aws-lc-rs`/`aws-lc-sys`/`cc`/`cmake`/`bindgen`/`pkg-config`/`native-tls`/`libz-sys` 原生构建依赖。

`dist/SHA256SUMS`（覆盖 9 个文件：双二进制、`server.toml`、`client.toml`、两个 service、`README.md`、`PROTOCOL.md`、`TEST-REPORT.md`）在最终文档更新后重新生成并 `sha256sum -c` 校验（预期 9 项 OK）。

故意失败例复核（日志 `state/logs/hr-opt-05-negative-checks.log`，均非零退出）：错误架构 ELF 校验 exit 1、`/bin/true` 动态 ELF 校验 exit 1、篡改制品字节后 `sha256sum -c` exit 1。

## 6. 测试构成与结果（81 项）

```text
lib (src 单元测试: heartbeat 6 + protocol 2 + metrics 2 + policy 3)  13 passed; 0 failed
tests/hr02_reliability.rs                                            10 passed; 0 failed
tests/hr03_security.rs                                               27 passed; 0 failed
tests/hr_opt_02_framing.rs                                            8 passed; 0 failed
tests/hr_opt_03_relay.rs (03a 8 + 03b 6 + 03c 3)                    17 passed; 0 failed
tests/integration.rs                                                  6 passed; 0 failed
doc tests                                                             0 passed; 0 failed
合计                                                                 81 passed; 0 failed
```

说明：基线历史为 56 项；候选最终为 81 项，新增 HR-OPT-02 分帧 8 项 + HR-OPT-03A/B/C 共 17 项。未降低任何测试/安全要求，未新增 `unsafe`。

## 7. HR-OPT-04 基准摘要（详见 `validation/BENCH-RESULTS.md`）

- 受控计划 `state/BENCH-PLAN.md` 冻结后执行；4 档（A 基线、B 仅加密热点 opt-level=3、C +接收缓冲优化、D +最终 relay/统计/LED 修复）× 3 轮 × 13 场景 = **156/156 `ok=true`**，x86_64 musl release、回环 IPv4、每档每场景独立新进程；有效 profile 日志确认 A 热点 crate 为 `opt-level=z`，B/C/D 四热点 crate 为 `opt-level=3`。
- bulk 中位吞吐（MiB/s，3 轮 min..max 见结果文档）：
  - n=1：A 41.41 → B 110.69 → C 111.30 → D 108.12（D/A 2.61×）
  - n=4：A 43.38 → B 127.82 → C 136.02 → D 130.43（D/A 3.01×）
  - n=16：A 44.43 → B 149.44 → C 149.90 → D 151.06（D/A 3.40×）
- bulk CPU ms/MiB 中位：A n=1/4/16 为 51.88/52.19/48.75，D 为 21.25/18.91/15.43；B 起主要收益来自加密热点 opt-level=3。
- interactive p50 RTT（n=16 中位）：A 0.990 ms、D 0.781 ms；四档 3 轮范围有重叠，不作强结论。
- lowrate 计数器全部精确匹配，时长由 100 ms 夹具决定约 2.02 s；reconnect 全部 generation 1→2 且校验流全成功。idle 10 s CPU tick 为 0（10 ms 分辨率）。
- 体积：ARMv7 A 1,399,484 → D 1,412,476（+12,992 B / +0.93%）；x86_64 A 1,736,616 → D 1,746,216（+9,600 B / +0.55%）。ARM 仅比较体积，**未做 ARM 性能测量**。
- 局限：仅 x86_64 musl 宿主回环、每档 3 轮、共享 4 vCPU 容器、无物理网络/NAT/丢包、CPU tick 10 ms；不做 Cortex-A5/WS1608/15 MB RSS 结论；G3/G4 仍 PENDING。

## 8. QEMU ARM 用户态冒烟（明确 SKIPPED）

```text
=== 7. QEMU ARM 用户态冒烟（仿真；缺失时明确跳过、不冒充通过） ===
SKIPPED（仿真冒烟）：未找到 qemu-arm 或 qemu-arm-static；未执行 ARM 用户态仿真，不冒充通过。
```

## 9. 最终发布包与不混合修订

- 独立版本化发布包：`release/HomeRelay-<最终提交短哈希>-opt.zip`（不覆盖基线 `inputs/HomeRelay-cfbb71c.zip`；基线包保持只读）。
- 包内容：候选最终源码（含 `src/`、`tests/`、`Cargo.toml`、`Cargo.lock`、`rust-toolchain.toml`、`.cargo/config.toml`）、可复现脚本（含 `build-and-verify.sh`、`validate-elf.py`、`measure-profiles.*`、HR-OPT-04 基准脚本）、`dist/` 配置样例、systemd unit、文档、双已验证二进制、`dist/SHA256SUMS` 与包级 `SHA256SUMS.release`；另含基准结果的 `validation/BENCH-RESULTS.md`；最终验收报告位于工作区 `state/FINAL-REPORT.md`。
- 发布包 zip 自身 SHA256 与大小记录在 `state/FINAL-REPORT.md` 与 `state/PROGRESS.md`（zip 不可能包含自身哈希）。

## 10. 未决项与解除条件

1. **G3（PENDING）**：将 `dist/homerelay-linux-armv7-musl`、`client.toml`、`homerelay-client.service` 部署至真实 WS1608，核对 `/sys/class/leds` 路径/权限，按 README 第 10 节执行 48 小时可靠性浸泡，实测 `VmRSS <= 15,000,000` 字节、LED 与断线重连行为，并做 1 月实机基准（见工作区 `state/FINAL-REPORT.md` 的 WS1608 基准与 soak 计划）。
2. **G4（PENDING）**：在真实云服务器与住宅宽带分别采集云直连、家庭直连、云经 HomeRelay（`curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me`）三组出口证据。
3. 本基准未收集独立 strace 系统调用计数；如需要，后续可单独运行 `scripts/bench-syscalls.py`（不用于吞吐/CPU 结论）。
