# HomeRelay 部署、构建与运维指南

HomeRelay 是为 Xunlei OneCloud WS1608（Amlogic S805 / ARMv7-A / 1 GB RAM）与 Linux x86_64 云主机设计的极简个人反向隧道 SOCKS5 代理。

> **当前状态提示（0.1.4 修复版，基线 `2c2faf8` 之上，未重建）**：本修订在 0.1.3 Beta（基线 `2c2faf8`）之上修复深度审查发现的五项问题（域名白名单条目校验、超时参数上限、版本号、`safe-update.sh` 回滚后保留事务记录、文档与测试报告对齐），并首次把 0.1.3 新增的出口防污染三项（域名白名单、连接/字节限速、IP 信誉自查脚本，默认全关）写入本指南与 `PROTOCOL.md`。**本轮修复环境没有 Rust 工具链：`cargo fmt --check`、`clippy`、`cargo test` 与双架构重建均为 NOT_RUN；`dist/` 下两个二进制仍是 0.1.3 构建产物，未包含 0.1.4 源码修复，`homerelay --version` 仍输出 `0.1.0`。** 需在具备工具链的机器上运行 `bash scripts/build-and-verify.sh` 重建并重新生成 `SHA256SUMS` 后才能用于 G3。G1/G2 的历史结论（0.1.3 基线：97 项测试、双静态二进制 ELF 校验）不代表本修订已验证。G3（WS1608 实机）与 G4（真实住宅宽带出口）仍为 PENDING。

## 1. `dist/` 交付清单

| 文件 | 说明 |
| --- | --- |
| `homerelay-linux-armv7-musl` | WS1608/ARMv7 静态 musl 二进制（ELF32 ARM EABI5 hard-float，无 `PT_INTERP`、无 `DT_NEEDED`） |
| `homerelay-linux-x86_64-musl` | 云主机/x86_64 静态 musl 二进制（ELF64 static-pie，无 `PT_INTERP`、`DT_NEEDED=0`） |
| `server.toml` | 服务端配置样例（仅占位路径与服务地址，不含任何真实密钥） |
| `client.toml` | 家庭端配置样例（`YOUR_SERVER_HOST` 为明显占位符，`psk_file` 为路径占位，不含任何真实密钥） |
| `homerelay-server.service` | 服务端 systemd unit，执行 `/usr/local/bin/homerelay server --config /etc/homerelay/server.toml` |
| `homerelay-client.service` | 家庭端 systemd unit，执行 `/usr/local/bin/homerelay client --config /etc/homerelay/client.toml` |
| `PROTOCOL.md` | 线协议与安全设计规范（已与当前实现核对一致） |
| `TEST-REPORT.md` | HR-06 出口防污染与 0.1.4 修复的测试、制品与门禁状态报告（0.1.4 部分为 NOT_RUN） |
| `README.md` | 本构建、部署与运维指南 |
| `SHA256SUMS` | 上述除自身外 9 个打包文件的 SHA256 校验和（`sha256sum -c` 可逐项校验） |

> 配置样例中的 `psk_file = "/etc/homerelay/psk"` 是**文件路径占位**而非 PSK 内容；仓库与 `dist/` 中不含任何真实密钥。部署前必须使用 `homerelay gen-psk` 在本机生成新的随机 32 字节 PSK，并通过安全渠道分发同一份文件。

## 2. 在构建机上编译双架构静态二进制

工具链由仓库内 `rust-toolchain.toml` 钉定为 Rust `1.100.1`（`profile = "minimal"`，目标含 `armv7-unknown-linux-musleabihf` 与 `x86_64-unknown-linux-musl`），依赖由 `Cargo.lock`（SHA256 `4a21bb0ce37979954c70910bbf6ebd9c7336201e1a39a4d7bd494a3e846098c6`）锁定。无需修改系统配置，可将 `rustup`/`cargo` 安装在用户目录。

```bash
export CARGO_NET_OFFLINE=true                 # 可复现的离线 `--locked` 构建
export CARGO_TARGET_DIR=/path/to/target       # 可选：独立构建输出目录（脚本已支持）
bash scripts/build-and-verify.sh
```

脚本按以下顺序执行（任一步骤失败即非零退出；本轮最终运行退出码 0，日志见 `validation/` 与工作区 `state/logs/hr-opt-05-build-verify.log`）：

1. 检查 `rustc`/`cargo` 版本；两个 musl 目标已安装时直接复用（仅缺失时尝试 `rustup target add`）；
2. 检查 `Cargo.lock` 存在且与 `Cargo.toml` 一致（`cargo metadata --locked`，缺失或不一致时拒绝继续）；
3. 执行 `cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings` 与 `cargo test --locked --target x86_64-unknown-linux-musl`（0.1.3 基线 97 passed, 0 failed；0.1.4 修订 NOT_RUN）；
4. 对两个目标执行 `cargo tree --locked` 依赖审计（ARMv7 92 个、x86_64 musl 94 个唯一 crate），出现 `openssl-sys`/`ring`/`aws-lc-rs`/`cc` 等原生构建依赖即失败；
5. 以 `--release --locked` 构建两个目标，并将制品复制到 `dist/homerelay-linux-armv7-musl` 与 `dist/homerelay-linux-x86_64-musl`；
6. 使用 `python3 scripts/validate-elf.py` 逐项校验 ELF32/EABI5/hard-float/静态、ELF64 静态、无 `PT_INTERP`、无 `DT_NEEDED`，并输出字节数与 SHA256；
7. 若宿主机存在 `qemu-arm`/`qemu-arm-static` 则执行 ARM `--help` 仿真冒烟，否则明确输出 `SKIPPED`（不冒充通过；本轮输出 `SKIPPED`）；
8. 执行 `scripts/measure-profiles.sh`，构建 x86_64 musl debug/release 双 profile 并做回环本机实测（仅作宿主参考，非 WS1608 实机数据）；
9. 在 `dist/` 内生成覆盖全部打包文件的 `SHA256SUMS`（双二进制、配置、service、README、PROTOCOL、TEST-REPORT）。

`dist/` 当前制品（**0.1.3 构建，源码修订 `d361338`，尚未按 0.1.4 源码重建**；工具链 1.100.1，`CARGO_NET_OFFLINE=true`）：

| 制品 | 字节数 | SHA256 |
| --- | ---: | --- |
| `dist/homerelay-linux-armv7-musl` | 1,427,788 | `b3ed1003f9cd9b8308a1ef79e32ec5b3d6599c40f1407444707a50714438ac96` |
| `dist/homerelay-linux-x86_64-musl` | 1,762,440 | `45e24e4b4715e592ce6a983a178c07145d4327507526aacdd55f7091242a3277` |

构建完成后可在 `dist/` 内复核校验和：

```bash
cd ../dist
sha256sum -c SHA256SUMS
# 预期 9 项全部 OK（双二进制 + 配置 + service + README + PROTOCOL + TEST-REPORT）
```

若需手动对比 `opt-level = "3"` 体积，可在已安装工具链与锁文件的前提下执行：

```bash
cargo build --profile release-fast --locked --target armv7-unknown-linux-musleabihf
cargo build --profile release-fast --locked --target x86_64-unknown-linux-musl
```

### 2.1 HR-OPT-04 可复现基准脚本

仓库 `scripts/` 提供 HR-OPT-04 受控基准脚本（仅 x86_64 musl 本机回环，不代表 WS1608/ARM 性能）：

- `scripts/bench-dataplane.rs`：仅 std 的数据面夹具（echo/bulk/interactive/lowrate/verify），可离线编译为静态 musl：
  `rustc --edition 2021 -O --target x86_64-unknown-linux-musl -C linker=rust-lld -C target-feature=+crt-static -C link-arg=-s scripts/bench-dataplane.rs -o bench-dataplane`；
- `scripts/bench-ablation.py`：A/B/C/D 四档 3 轮 13 场景汇总，生成 `bench-summary.json`、`bench-raw-*.json` 与运行日志；
- `scripts/bench-syscalls.py`：独立 `strace -f -c` 系统调用计数（其计时不用于吞吐/CPU 结论；本轮 156 样本基准未包含该项）。

完整测量口径见工作区冻结计划 `state/BENCH-PLAN.md`，数据与局限见随包 `validation/BENCH-RESULTS.md`（工作区 `state/BENCH-RESULTS.md`）。

## 3. 生成随机 PSK 与文件权限

切勿使用短口令或仓库中的任何占位值作为 PSK。在云端或本地可信终端使用系统 CSPRNG 生成 32 字节（64 位十六进制）随机密钥：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin homerelay
sudo mkdir -p /etc/homerelay
sudo sh -c 'homerelay gen-psk > /etc/homerelay/psk'
sudo chown root:homerelay /etc/homerelay/psk /etc/homerelay/*.toml
sudo chmod 0640 /etc/homerelay/psk
sudo chmod 0644 /etc/homerelay/*.toml
```

通过安全渠道（如 `scp`）将同一份 `/etc/homerelay/psk` 传输至 WS1608，保持权限 `0640` 且属组为 `homerelay`（或在单用户场景设为 `0600`）。不要将 PSK 写入配置文件、日志、命令行参数或本仓库。

## 4. 防火墙建议

- **云服务器**：仅对公网放行隧道端口 `7000/tcp`；**禁止**对公网开放 `1080/tcp`（SOCKS5）和 `17080/tcp`（可选 status）。
  ```bash
  sudo ufw allow 7000/tcp
  sudo ufw deny 1080/tcp
  ```
- **WS1608**：不需要任何公网 IP、入站端口转发、UPnP 或 DDNS，仅需允许出站 TCP 连接到云服务器 `7000/tcp`。

## 5. 部署 systemd 服务与 LED 最小权限

复制 `dist/` 中的二进制与配置后（`dist/homerelay-*` 与 `dist/*.service` 中的路径/子命令一致）：

```bash
# 云服务器（x86_64）
sudo install -m 0755 dist/homerelay-linux-x86_64-musl /usr/local/bin/homerelay
sudo install -m 0644 dist/server.toml /etc/homerelay/server.toml
sudo install -m 0644 dist/homerelay-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now homerelay-server

# WS1608（ARMv7；部署前先核对实际 /sys/class/leds 路径、max_brightness 与 trigger）
sudo install -m 0755 dist/homerelay-linux-armv7-musl /usr/local/bin/homerelay
sudo install -m 0644 dist/client.toml /etc/homerelay/client.toml
sudo install -m 0644 dist/homerelay-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now homerelay-client
```

部署前请将 `client.toml` 中的 `YOUR_SERVER_HOST:7000` 替换为实际云服务器地址，并按第 3 节生成/分发 `/etc/homerelay/psk`。

### WS1608 LED 校验与授权

在 WS1608 上先检查实际路径：
```bash
ls -la /sys/class/leds/
cat /sys/class/leds/onecloud:blue:alive/max_brightness /sys/class/leds/onecloud:blue:alive/trigger
```
如需以非 root 用户控制 LED，可在 `/etc/tmpfiles.d/homerelay-leds.conf` 中仅给三个 `brightness` 文件赋予 `homerelay` 组写权限（不要将服务改为 `root`）：
```text
z /sys/class/leds/onecloud:red:alive/brightness   0664 root homerelay - -
z /sys/class/leds/onecloud:blue:alive/brightness  0664 root homerelay - -
z /sys/class/leds/onecloud:green:alive/brightness 0664 root homerelay - -
```

## 6. 可选：减少 eMMC 写入的易失性 journald 日志

HomeRelay 本身不写本地数据库、历史记录或日志文件，所有日志输出至 stdout/stderr。若希望进一步保护 WS1608 的 8 GB eMMC，可手动评估并配置 `/etc/systemd/journald.conf.d/volatile.conf`：

```ini
[Journal]
Storage=volatile
RuntimeMaxUse=16M
```

**系统级影响提示**：`Storage=volatile` 为**全局** journald 设置，会导致重启后丢失所有系统服务的历史日志，不利于内核/网络故障追溯。请仅在确认接受该影响后再执行 `sudo systemctl restart systemd-journald`，不要静默应用。

## 7. 可选：WS1608 BBR 拥塞控制（须先检查再手动启用）

```bash
# 1. 检查内核是否支持 BBR 与 fq qdisc
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc

# 2. 仅在确认支持且获得批准后启用（写入 /etc/sysctl.d/99-homerelay-bbr.conf）
# net.core.default_qdisc = fq
# net.ipv4.tcp_congestion_control = bbr
sudo sysctl --system

# 3. 回滚命令（恢复 cubic/fq_codel）
sudo rm -f /etc/sysctl.d/99-homerelay-bbr.conf
sudo sysctl -w net.ipv4.tcp_congestion_control=cubic
sudo sysctl -w net.core.default_qdisc=fq_codel
```

## 8. 客户端使用与验证

```bash
# 必须使用 --socks5-hostname，确保域名由家庭 WS1608 解析
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me

# 环境变量方式（适用于支持 SOCKS5h 的命令行/代理工具）
export ALL_PROXY=socks5h://127.0.0.1:1080
```

**浏览器配置**：
- **Firefox**：网络设置 -> 手动代理 -> SOCKS 主机 `127.0.0.1`、端口 `1080`、选择 `SOCKS v5` -> 勾选“使用 SOCKS v5 时代理 DNS 查询”。建议关闭 DoH 防止绕过。
- **Chromium**：启动参数 `--proxy-server="socks5://127.0.0.1:1080" --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`。

## 8.1 出口防污染（0.1.3 起，默认全关）

家庭端 `client.toml` 的三项配置用于降低住宅出口 IP 被借道流量污染信誉的风险，默认均为关闭，升级后既有行为不变。

- **域名白名单 `allow_domains = []`**：非空时只允许匹配的目标域名出站，判定在家庭端 DNS 解析之前执行。条目 `example.com` 匹配 `example.com` 及任意子域，不匹配 `evil-example.com` 或 `example.com.evil.com`；大小写不敏感，尾随点规范化。白名单启用后 IP 字面量目标一律拒绝。条目校验在启动时进行：空串、通配符 `*`、空白/非法字符、空标签、**IP 字面量形态（如 `"192.168.1.5"`）与单标签条目（如 `"com"`）** 均报错，条目至少需要两个标签。
- **连接速率 `max_new_connections_per_minute = 0`**：令牌桶，补充速率 `N/60` 个/秒、桶容量 `N`，即“速率加突发”——任意 60 秒内放行数可超过 `N`（最多约 `2N`），长期平均收敛到 `N`/分钟。超限立即返回 SOCKS5 失败应答，不排队。
- **字节速率 `max_bytes_per_second = 0`**：上下行共享一个令牌桶，补充速率 `N` 字节/秒、桶容量 `N` 字节（约 1 秒额度的突发）。按**明文负载字节**计，不含 Noise/yamux/TCP 协议开销，实际线速略高于设定值。
- **IP 信誉自查 `scripts/check-ip-reputation.sh [IPv4]`**：手工工具，查询 Spamhaus ZEN 与 Barracuda。退出码 `0` 未命中、`1` 命中、`2` 用法/工具错误、`3` 查询失败。不在任何自动路径上被调用，需自行联网执行。
- **超时参数范围**：所有 `*_secs` 参数取值 `1..=86400`，越界启动报错。
- **同一 PSK 只跑一个客户端**：服务端只保留一个已确认会话，新客户端完成握手会立刻取消旧会话及其上的业务连接。

## 9. 已知局限性

1. **仅支持 TCP**：不支持 SOCKS5 `UDP ASSOCIATE`、`BIND`、QUIC/HTTP3 或透明路由。
2. **DNS/DoH 绕过**：无法拦截应用自行发起的 DoH/DoT 或直连 DNS 请求。
3. **单 TCP 队头阻塞**：所有子流复用单条 TCP 隧道，丢包高时相互影响。
4. **家庭上行带宽**：实际吞吐受中国电信家宽上行与 S805 无硬件 AES 加速的软加密 CPU 上限影响。
5. **非透明连接迁移**：隧道断开时已有 TCP 流会中断，重连后仅新请求自动恢复。
6. **限速为令牌桶语义**：不是严格的滑动窗口上限，存在有界突发；字节限速按明文计。
7. **`dist/` 二进制未按 0.1.4 重建**：本修订只含源码与文档改动，重建前不要用 `dist/` 二进制验证 0.1.4 修复。

## 10. 48 小时 WS1608 可靠性浸泡测试方案（G3 待执行）

1. 在 WS1608 启动客户端并记录初始状态：`ps -o pid,rss,vsz,nlwp -p $(pidof homerelay)`、`cat /proc/$(pidof homerelay)/status | grep -E 'VmRSS|VmHWM|Threads'`。
2. 运行 48 小时混合负载脚本：每小时含 30 分钟空闲、20 分钟 4~16 并发持续下载、5 分钟突发短连接、每 6 小时模拟一次网络闪断/服务端重启。
3. 每 10 分钟采集一次 `VmRSS`、`VmHWM`、打开 FD 数（`ls /proc/<pid>/fd | wc -l`）和 `/status` 指标 JSON。
4. 验收断言：稳态 `VmRSS <= 15,000,000` 字节、无持续内存线性增长、每次断线重连后新 `curl --socks5-hostname` 请求成功且 `session_generation` 正常递增。

## 11. 更新、备份、回滚与排障

- **备份/回滚**：升级前 `sudo cp /usr/local/bin/homerelay /usr/local/bin/homerelay.bak`，回滚时覆盖还原并 `sudo systemctl restart homerelay-server`（或 `client`）。
- **排障命令**：
  ```bash
  sudo systemctl status homerelay-server homerelay-client
  sudo journalctl -u homerelay-client -n 100 --no-pager
  ss -tlnp | grep -E '7000|1080'
  ```
