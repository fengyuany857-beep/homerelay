# WS1608 整机运维与独立服务整合目录 (`ws1608/`)

直接把本目录放到 `fengyuany857-beep/homerelay` 仓库根目录下即可——**单仓库统一管理，运行期严格进程隔离**，不会污染 `homerelay` Rust 核心二进制（~1.4 MB）和 15 MB RSS 预算。

## 目录结构

```text
ws1608/
├── deploy.sh                         # 模块化一键部署脚本（按需勾选，幂等，不覆盖已有密钥/配置）
├── rescue-ssh/                       # 独立于 HomeRelay 的 OpenSSH 反向救急隧道
│   ├── ws1608-rescue-ssh.service
│   ├── cloud-authorized_keys.example
│   └── README.md
├── self-heal/                        # 自动自愈与防改崩回滚
│   ├── homerelay-healthcheck.sh      # 零 eMMC 持久写入，状态放 /run tmpfs
│   ├── homerelay-healthcheck.service
│   ├── homerelay-healthcheck.timer   # 每 5 分钟巡检一次
│   └── safe-update.sh                # 备份 .bak -> 重启校验 -> 失败自动回滚
└── system/
    ├── preflight-check.sh            # 只读体检：OS/内存/eMMC/LED/watchdog/BBR
    └── volatile-journald.conf        # 可选：全局内存日志（护 8 GB eMMC，重启丢历史日志）
```

## 快速用法

```bash
# 1. 部署前先做只读体检
sudo bash ws1608/deploy.sh --check-only

# 2. 按需一键部署（不会静默覆盖现有 /etc/homerelay/client.toml 或密钥）
sudo bash ws1608/deploy.sh --with-homerelay --with-rescue-ssh --with-self-heal

# 3. 以后远程升级二进制或改配置，用自动回滚脚本防锁死
sudo /usr/local/lib/ws1608/safe-update.sh --bin /tmp/homerelay-linux-armv7-musl
```

## 安全与隔离约束

- `ws1608-rescue-ssh.service` 使用独立无特权账号 `ws1608-rescue`，云端仅绑 `127.0.0.1:2222`，且**完全不依赖 HomeRelay**。
- `deploy.sh` 默认**不会**自动启用 `volatile-journald.conf`，只有显式传入 `--with-volatile-journal` 时才会修改全局 journald。
- 所有脚本均不含任何真实密钥、IP 或密码。
- HomeRelay 无 HTTP status 端点；健康判定用 unit 状态 + 到 server_addr 的已建立 TCP 连接（ss），不假设 READY 接口。
- 维护模式：`touch /run/ws1608-maintenance`（重启失效）或 `/etc/ws1608/maintenance`（持久）时巡检跳过干预；safe-update 运行期间自动设置前者。
- deploy.sh 只做首次安装：已有不同版本二进制时拒绝覆盖，升级一律走 safe-update.sh。
