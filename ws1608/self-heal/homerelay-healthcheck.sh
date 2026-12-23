#!/usr/bin/env bash
set -euo pipefail

# WS1608 轻量健康巡检（systemd timer 每 5 分钟触发，状态只放 /run tmpfs）
# 健康信号（HomeRelay 无 HTTP status 端点，不假设其存在）：
#   1. homerelay-client.service 处于 active；
#   2. 若能从 client.toml 解析 server_addr 且 ss 可用，要求存在到该地址的已建立 TCP 连接。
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

unit_installed() { systemctl list-unit-files "$1" >/dev/null 2>&1; }
unit_enabled() { systemctl is-enabled --quiet "$1" 2>/dev/null; }
unit_active() { systemctl is-active --quiet "$1"; }

check_rescue() {
  local unit="ws1608-rescue-ssh.service"
  unit_installed "${unit}" || return 0
  unit_enabled "${unit}" || return 0
  if ! unit_active "${unit}"; then
    echo "[self-heal] ${unit} enabled but not active; restarting..."
    systemctl restart "${unit}" || echo "[self-heal] restart of ${unit} FAILED" >&2
  fi
}

tunnel_connected() {
  command -v ss >/dev/null 2>&1 || return 0
  [[ -r "${CLIENT_TOML}" ]] || return 0
  local addr host port ip
  addr="$(grep -E '^[[:space:]]*server_addr[[:space:]]*=' "${CLIENT_TOML}" | head -1 | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/')"
  [[ -n "${addr}" && "${addr}" == *:* ]] || return 0
  host="${addr%:*}"; port="${addr##*:}"
  ip="$(getent ahostsv4 "${host}" 2>/dev/null | awk 'NR==1{print $1}')"
  [[ -n "${ip}" ]] || ip="${host}"
  ss -tn state established "( dst ${ip}:${port} )" 2>/dev/null | grep -q ESTAB
}

check_rescue

unit_installed "homerelay-client.service" || exit 0
unit_enabled "homerelay-client.service" || exit 0

healthy=1
unit_active "homerelay-client.service" || healthy=0
if (( healthy )) && ! tunnel_connected; then
  healthy=0
  echo "[self-heal] homerelay-client active but no established tunnel connection"
fi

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
