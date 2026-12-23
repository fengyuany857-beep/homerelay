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

## 仓库结构

| 路径 | 说明 |
| --- | --- |
| `src/` | 源码（协议、加密、relay、SOCKS5、策略、心跳、LED） |
| `tests/` | 集成与回归测试（81 项） |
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

## 部署

见 [dist/README.md](dist/README.md)：生成 PSK、安装二进制与配置、启用 systemd unit 的完整步骤。配置样例只含路径占位，不含任何真实密钥。

WS1608 整机部署用 [ws1608/](ws1608/README.md) 的模块化脚本：先 `--check-only` 只读体检，再按需 `--with-homerelay --with-rescue-ssh --with-self-heal`。

## 更新

不支持热更新。升级走 `ws1608/self-heal/safe-update.sh`：备份、原子替换、重启、观察窗健康验证，失败自动回滚。重启期间隧道短暂中断、已有连接断开，客户端重连后恢复；不是无感切换。

## 状态

0.1.2 Beta：构建候选已验收（81 项测试全绿、双静态二进制已验），ws1608 运维包经三轮审计修复后冻结。WS1608 实机运行与真实住宅出口验证待完成，暂非生产就绪，不批准无人值守自动升级。
