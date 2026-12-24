# HomeRelay

私有反向隧道 SOCKS5：云端服务经你家宽带出网，住宅 IP 出口。单个 Rust 程序，双架构静态 musl 二进制（ARMv7 hard-float 客户端 + x86_64 服务端），无运行时依赖。

为迅雷 OneCloud WS1608（Amlogic S805 / ARMv7-A / 1 GB RAM）与 Linux x86_64 云主机设计：家里的小盒子主动连出到云端，云端的 SOCKS5 流量经加密隧道从住宅宽带出去。

## 功能

- 反向隧道：家庭端主动连出，无需公网 IP、无需端口映射
- Noise 协议认证 + ChaCha20-Poly1305 加密，32 字节 PSK，`homerelay gen-psk` 一键生成
- Yamux 多路复用：默认 16 条业务流 + 1 条控制流
- SOCKS5 远程 DNS、私网目的地址策略、默认只监听回环
- 代数安全重连 + 心跳看门狗，断线自恢复
- 回环状态端点：`status_listen = "127.0.0.1:17081"` 提供 READY、心跳年龄与流量 JSON（默认关闭）
- WS1608 运维包：独立救援反向 SSH、自愈巡检、安全更新自动回滚（见 ws1608/）
- 有界资源：定长接收缓冲、背压、取消安全的字节计数，客户端 RSS 目标 15 MB
- LED 活动指示（WS1608）：低速率流量也亮绿灯，空闲自动熄灭
- 出口防污染：家庭端目标域名白名单、连接/字节令牌桶限速、DNSBL 信誉自查脚本

## 仓库结构

| 路径 | 说明 |
| --- | --- |
| `src/` | 源码（协议、加密、relay、SOCKS5、策略、心跳、LED） |
| `tests/` | 集成与回归测试（97 项集成 + 单元测试，见 `dist/TEST-REPORT.md`） |
| `scripts/` | 构建验证与基准脚本 |
| `dist/` | 双架构预构建二进制、配置样例、systemd unit、协议与测试报告 |
| `ws1608/` | WS1608 整机运维：模块化部署、独立救援 SSH、自愈巡检、安全更新回滚 |

## 构建

工具链由 `rust-toolchain.toml` 钉定，依赖由 `Cargo.lock` 锁定。

```bash
export CARGO_NET_OFFLINE=true
bash scripts/build-and-verify.sh
```

脚本依次执行格式检查、clippy、musl 全量测试、双目标 release 构建、依赖审计与 ELF 严格校验，任一步失败即非零退出。

## 出口防护

家庭端（client）可通过 `dist/client.toml` 的三项配置降低住宅 IP 被借道流量污染信誉的风险。三项默认均为关闭，升级后既有行为不变。

### 域名白名单：`allow_domains = []`

- 空数组（默认）= 不启用白名单，保持既有出站策略。
- 非空 = 只允许匹配的目标域名出站；在家庭端 DNS 解析之前按目标域名判定，白名单外目标返回与既有策略拒绝一致的 SOCKS5 应答（`0x02 Not Allowed`），拒绝日志复用限速日志机制，不记录 PSK 等秘密。
- 匹配规则：条目 `example.com` 匹配 `example.com` 与任意子域 `*.example.com`，不匹配 `evil-example.com`，也不匹配 `example.com.evil.com`。匹配大小写不敏感，目标域名尾随点（如 `example.com.`）会先规范化再匹配。
- **白名单启用后，IP 字面量目标（IPv4/IPv6，包括以域名形式携带的 IP）一律拒绝**，因为无法核验 IP 的域名归属；需要访问某个服务时请使用域名条目。
- 配置校验：空字符串、含通配符 `*`、含空格/非法字符、空标签或超长标签的条目会在启动时直接报错拒绝，不会静默忽略。
- 条目形态校验：IP 字面量形态的条目（如 `"192.168.1.5"`）与单标签条目（如 `"com"`）同样在启动时报错——前者永远匹配不到目标，后者等于放行整个顶级域。条目至少需要两个标签。

### 限速：`max_new_connections_per_minute` / `max_bytes_per_second`

两个限速都是令牌桶，语义是**速率加突发**，不是严格的滑动窗口上限：

- `max_new_connections_per_minute = N`（默认 `0`，不限）：补充速率 `N/60` 个/秒，桶容量 `N`。进程启动时桶是满的，空闲一段时间后也能再次突发，所以任意 60 秒内实际放行的新连接数可超过 `N`（最多约 `2N`），长期平均收敛到 `N`/分钟。超限的新业务流立即返回 SOCKS5 失败应答，不排队。
- `max_bytes_per_second = N`（默认 `0`，不限）：上行与下行共享同一个桶，补充速率 `N` 字节/秒，桶容量 `N` 字节，即允许约 1 秒额度的突发。计数口径是**明文负载字节**，不含 Noise、yamux 与 TCP 的协议开销，实际线速比设定值略高。在 relay 拷贝路径写入下游前节流，使用异步等待（不忙等），每方向缓冲仍受既有 `relay_buffer_bytes` 约束。
- 两个令牌桶均有界、基于单调时钟、并发安全，内存占用为常数且与连接数无关。负数或超出上限/溢出值会在启动配置校验时报错。

### 超时参数范围

所有以秒计的超时与心跳参数（`heartbeat_interval_secs`、`heartbeat_timeout_secs`、`handshake_timeout_secs`、`dns_timeout_secs`、`connect_timeout_secs`、`socks5_timeout_secs`、`stream_open_timeout_secs`）取值范围为 `1..=86400`。`0` 或超过上限的值在启动时报错，不再被静默接受。

### 同一 PSK 只跑一个客户端

服务端在同一个隧道端口上只保留一个已确认的会话：新的客户端完成握手后，会立刻取消旧会话及其上正在传输的业务连接。因此**同一份 PSK 同一时间只应运行一个客户端**；在第二台设备上用同一 PSK 启动客户端，会反复掐断第一台设备上在传的连接。

### 出口 IP 信誉自查：`scripts/check-ip-reputation.sh`

脚本不需要 API key、不需要任何秘密，使用公开 DNSBL（Spamhaus ZEN `zen.spamhaus.org`、Barracuda `b.barracudacentral.org`）检查本机公网出口 IPv4：

```bash
# 自动获取本机公网出口 IP 并查询（DNS/HTTPS 均不可用时可显式传 IP）
sh scripts/check-ip-reputation.sh

# 显式指定 IP
sh scripts/check-ip-reputation.sh 203.0.113.10
```

- 逐项输出 `[CLEAN]` / `[HIT]` / `[ERROR]`，并给出汇总。
- 退出码：`0` = 全部查询正常且未命中；`1` = 命中黑名单；`3` = 未命中但存在查询失败（与命中区分）；`2` = 参数/非法 IP/缺少 `dig` 或 `host`。
- 缺少 `dig` 和 `host` 时会给出明确安装提示并非零退出；脚本通过 `sh -n` 语法检查。

## 部署

见 [dist/README.md](dist/README.md)：生成 PSK、安装二进制与配置、启用 systemd unit 的完整步骤。配置样例只含路径占位，不含任何真实密钥。

WS1608 整机部署用 [ws1608/](ws1608/README.md) 的模块化脚本：先 `--check-only` 只读体检，再按需 `--with-homerelay --with-rescue-ssh --with-self-heal`。

## 更新

不支持热更新。升级走 `ws1608/self-heal/safe-update.sh`：备份、原子替换、重启、观察窗健康验证，失败自动回滚。重启期间隧道短暂中断、已有连接断开，客户端重连后恢复；不是无感切换。

## 状态

0.1.4（源码与文档已修订，**二进制待重建**）：在 0.1.3 基础上修复深度审查发现的五项问题——域名白名单条目校验收紧（拒绝 IP 字面量与单标签条目）、超时参数增加 `1..=86400` 上限、版本号对齐、`safe-update.sh` 回滚未验证通过时保留事务记录、文档与 TEST-REPORT 对齐。出口防污染三项（域名白名单、连接/字节限速、IP 信誉自查脚本）默认全关，协议、认证与既有出站策略未改动。本轮修复环境没有 Rust 工具链：`cargo fmt`/`clippy`/`test` 与双架构重建均为 NOT_RUN，`dist/` 下的二进制仍是 0.1.3 构建产物（`--version` 输出 `0.1.0`），需在具备工具链的机器上运行 `scripts/build-and-verify.sh` 重建后才能用于 G3。WS1608 实机运行与真实住宅出口验证待完成，暂非生产就绪，不批准无人值守自动升级。
