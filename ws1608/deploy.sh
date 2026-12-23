#!/usr/bin/env bash
set -euo pipefail

# WS1608 模块化一键部署脚本（显式参数选择，幂等执行，绝不静默覆盖敏感配置）
#
# 用法示例：
#   1) 仅做只读体检：
#        sudo ./ws1608/deploy.sh --check-only
#   2) 安装 HomeRelay + 独立救急 SSH + 自愈巡检（默认不改全局 journald）：
#        sudo ./ws1608/deploy.sh --with-homerelay --with-rescue-ssh --with-self-heal
#   3) 如明确接受重启丢系统历史日志，额外启用内存日志：
#        sudo ./ws1608/deploy.sh --with-volatile-journal

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DO_CHECK=0
DO_HOMERELAY=0
DO_RESCUE=0
DO_SELF_HEAL=0
DO_VOLATILE_JOURNAL=0

if [[ $# -eq 0 ]]; then
  echo "请显式指定至少一个选项："
  echo "  --check-only            只读检查硬件/OS/LED/watchdog/BBR"
  echo "  --with-homerelay        安装 HomeRelay 客户端二进制与 systemd 单元"
  echo "  --with-rescue-ssh       安装独立 OpenSSH 反向救急隧道单元"
  echo "  --with-self-heal        安装 5 分钟健康巡检 timer 与 safe-update.sh"
  echo "  --with-volatile-journal 启用全局 Storage=volatile（重启丢历史日志，护 eMMC）"
  exit 1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only) DO_CHECK=1; shift ;;
    --with-homerelay) DO_HOMERELAY=1; shift ;;
    --with-rescue-ssh) DO_RESCUE=1; shift ;;
    --with-self-heal) DO_SELF_HEAL=1; shift ;;
    --with-volatile-journal) DO_VOLATILE_JOURNAL=1; shift ;;
    *) echo "未知选项: $1" >&2; exit 2 ;;
  esac
done

if (( DO_CHECK )); then
  if (( DO_HOMERELAY || DO_RESCUE || DO_SELF_HEAL || DO_VOLATILE_JOURNAL )); then
    echo "错误：--check-only 不能与其他选项同传" >&2; exit 2
  fi
  bash "${SCRIPT_DIR}/system/preflight-check.sh"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "错误：安装/启用 systemd 服务需要 sudo/root 权限。" >&2
  exit 1
fi

if (( DO_HOMERELAY )); then
  BIN_SRC="${REPO_ROOT}/dist/homerelay-linux-armv7-musl"
  CFG_SRC="${REPO_ROOT}/dist/client.toml"
  UNIT_SRC="${REPO_ROOT}/dist/homerelay-client.service"

  [[ -f "${BIN_SRC}" ]] || { echo "缺少 ARMv7 二进制: ${BIN_SRC}" >&2; exit 1; }
  [[ -f "${UNIT_SRC}" ]] || { echo "缺少 systemd 单元: ${UNIT_SRC}" >&2; exit 1; }

  id -u homerelay >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin homerelay
  mkdir -p /etc/homerelay
  if [[ -f /usr/local/bin/homerelay ]]; then
    if cmp -s "${BIN_SRC}" /usr/local/bin/homerelay; then
      echo "[deploy] 二进制与已安装版本相同，跳过。"
    else
      echo "错误：已存在不同版本的 /usr/local/bin/homerelay。升级请走 safe-update.sh（带备份与回滚），deploy 只做首次安装。" >&2
      exit 1
    fi
  else
    install -m 0755 "${BIN_SRC}" /usr/local/bin/homerelay
  fi
  # LED 权限：让 homerelay 组可写三色 LED brightness（tmpfiles 持久化）
  mkdir -p /etc/tmpfiles.d
  cat > /etc/tmpfiles.d/homerelay-leds.conf <<'EOF'
z /sys/class/leds/onecloud:red:alive/brightness 0664 root homerelay -
z /sys/class/leds/onecloud:blue:alive/brightness 0664 root homerelay -
z /sys/class/leds/onecloud:green:alive/brightness 0664 root homerelay -
EOF
  systemd-tmpfiles --create /etc/tmpfiles.d/homerelay-leds.conf 2>/dev/null || true

  if [[ ! -f /etc/homerelay/client.toml ]]; then
    install -m 0644 "${CFG_SRC}" /etc/homerelay/client.toml
    sed -i 's|^# status_listen = "127.0.0.1:17081"|status_listen = "127.0.0.1:17081"|' /etc/homerelay/client.toml
    echo "[deploy] 已写入模板 /etc/homerelay/client.toml（已启用回环 status_listen 供健康检查），请填入实际 server_addr 后再启动。"
  else
    echo "[deploy] 保留现有 /etc/homerelay/client.toml（不覆盖）。"
  fi

  install -m 0644 "${UNIT_SRC}" /etc/systemd/system/homerelay-client.service
  systemctl daemon-reload
  server_addr="$(grep -E '^[[:space:]]*server_addr[[:space:]]*=' /etc/homerelay/client.toml | head -1 | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/')"
  if [[ -f /etc/homerelay/psk && -n "${server_addr}" && "${server_addr}" != *"YOUR_SERVER_HOST"* ]]; then
    systemctl enable --now homerelay-client.service
    echo "[deploy] homerelay-client.service 已启用并启动。"
  else
    echo "[deploy] 未自动启动：请先准备 /etc/homerelay/psk 并修改 /etc/homerelay/client.toml 中的 YOUR_SERVER_HOST。"
  fi
fi

if (( DO_RESCUE )); then
  id -u ws1608-rescue >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ws1608-rescue
  mkdir -p /etc/ws1608
  UNIT_DST="/etc/systemd/system/ws1608-rescue-ssh.service"
  if [[ ! -f "${UNIT_DST}" ]]; then
    install -m 0644 "${SCRIPT_DIR}/rescue-ssh/ws1608-rescue-ssh.service" "${UNIT_DST}"
    echo "[deploy] 已安装 ${UNIT_DST}，请将 SERVER_HOST 替换为云主机地址并按 rescue-ssh/README.md 配好密钥。"
  else
    # 救援通道保护：已有 unit 永不静默修改（可能含自定义端口/密钥路径）
    if ! cmp -s "${SCRIPT_DIR}/rescue-ssh/ws1608-rescue-ssh.service" "${UNIT_DST}"; then
      echo "[deploy] 注意：现有 ${UNIT_DST} 与模板不同，已保留不动。如需更新请人工核对后修改。"
    fi
  fi
  systemctl daemon-reload
  if [[ -f /etc/ws1608/rescue_ed25519 && -f /etc/ws1608/known_hosts ]] && ! grep -q "SERVER_HOST" "${UNIT_DST}"; then
    systemctl enable --now ws1608-rescue-ssh.service
    echo "[deploy] ws1608-rescue-ssh.service 已启用并启动。"
  else
    echo "[deploy] 未自动启动：请先完成 rescue-ssh/README.md 中的密钥、known_hosts 与 SERVER_HOST 配置。"
  fi
fi

if (( DO_SELF_HEAL )); then
  mkdir -p /usr/local/lib/ws1608
  install -m 0755 "${SCRIPT_DIR}/self-heal/homerelay-healthcheck.sh" /usr/local/lib/ws1608/homerelay-healthcheck.sh
  install -m 0755 "${SCRIPT_DIR}/self-heal/safe-update.sh" /usr/local/lib/ws1608/safe-update.sh
  install -m 0644 "${SCRIPT_DIR}/self-heal/health-lib.sh" /usr/local/lib/ws1608/health-lib.sh
  install -m 0644 "${SCRIPT_DIR}/self-heal/ws1608-update-recover.service" /etc/systemd/system/ws1608-update-recover.service
  systemctl enable ws1608-update-recover.service >/dev/null 2>&1 || true
  install -m 0644 "${SCRIPT_DIR}/self-heal/homerelay-healthcheck.service" /etc/systemd/system/homerelay-healthcheck.service
  install -m 0644 "${SCRIPT_DIR}/self-heal/homerelay-healthcheck.timer" /etc/systemd/system/homerelay-healthcheck.timer
  systemctl daemon-reload
  systemctl enable --now homerelay-healthcheck.timer
  echo "[deploy] homerelay-healthcheck.timer 已启用（每 5 分钟巡检一次，零 eMMC 持久写入）。"
fi

if (( DO_VOLATILE_JOURNAL )); then
  mkdir -p /etc/systemd/journald.conf.d
  install -m 0644 "${SCRIPT_DIR}/system/volatile-journald.conf" /etc/systemd/journald.conf.d/volatile.conf
  systemctl restart systemd-journald
  echo "[deploy] 已启用全局 volatile journald（重启会丢失历史系统日志）。"
fi

echo "[deploy] 完成。"
