#!/usr/bin/env bash
set -euo pipefail

# WS1608 轻量健康巡检（systemd timer 每 5 分钟触发，状态只放 /run tmpfs）
# 健康信号：共享 health-lib.sh —— status_listen 已配置时以 /status 的
# READY + 心跳新鲜度为主信号；未配置时退化为 active + ss 连接（诊断级）。
# 建议在 client.toml 启用 status_listen = "127.0.0.1:17081"。
# 连续 MAX_FAILS 次不健康才重启；重启失败不清除计数。
# 维护模式：存在 /run/ws1608-maintenance 或 /etc/ws1608/maintenance 时跳过全部干预。

MAX_FAILS="${MAX_FAILS:-2}"
STATE_DIR="${STATE_DIR:-/run/ws1608-healthcheck}"
FAIL_FILE="${STATE_DIR}/homerelay.fails"
CLIENT_TOML="${CLIENT_TOML:-/etc/homerelay/client.toml}"

if [[ -e /run/ws1608-maintenance || -e /etc/ws1608/maintenance ]]; then
  echo "[self-heal] maintenance mode; skipping"
  exit 0
fi

mkdir -p "${STATE_DIR}"

# 与 safe-update 共用互斥锁：更新进行中巡检直接让路
exec 8>"/run/ws1608-safe-update.lock"
if ! flock -n 8; then
  echo "[self-heal] safe-update in progress; skipping"
  exit 0
fi

unit_installed() { systemctl list-unit-files "$1" >/dev/null 2>&1; }
unit_enabled() { systemctl is-enabled --quiet "$1" 2>/dev/null; }
unit_active() { systemctl is-active --quiet "$1"; }

# shellcheck source=health-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/health-lib.sh"

check_rescue() {
  local unit="ws1608-rescue-ssh.service"
  unit_installed "${unit}" || return 0
  unit_enabled "${unit}" || return 0
  if ! unit_active "${unit}"; then
    echo "[self-heal] ${unit} enabled but not active; restarting..."
    systemctl restart "${unit}" || echo "[self-heal] restart of ${unit} FAILED" >&2
  fi
}


# shellcheck source=health-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/health-lib.sh"

check_rescue

unit_installed "homerelay-client.service" || exit 0
unit_enabled "homerelay-client.service" || exit 0

healthy=1; hrc=0
hr_healthy "${CLIENT_TOML}" || hrc=$?
if (( hrc == 2 )); then
  echo "[self-heal] health UNKNOWN (no status_listen, ss unavailable/unparseable); not counting, not restarting. Enable status_listen in client.toml."
  exit 0
fi
(( hrc == 0 )) || healthy=0

if (( healthy )); then
  echo 0 > "${FAIL_FILE}"
  exit 0
fi

prev=0
[[ -f "${FAIL_FILE}" ]] && prev="$(cat "${FAIL_FILE}" 2>/dev/null || echo 0)"
[[ "${prev}" =~ ^[0-9]+$ ]] || prev=0
cur=$((prev + 1))
echo "${cur}" > "${FAIL_FILE}"
echo "[self-heal] HomeRelay unhealthy (consecutive=${cur}/${MAX_FAILS})"

if (( cur >= MAX_FAILS )); then
  echo "[self-heal] threshold reached; restarting homerelay-client.service"
  if systemctl restart homerelay-client.service; then
    echo 0 > "${FAIL_FILE}"
  else
    echo "[self-heal] restart FAILED; keeping failure count" >&2
  fi
fi
