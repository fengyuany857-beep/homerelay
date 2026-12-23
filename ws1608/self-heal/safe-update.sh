#!/usr/bin/env bash
set -euo pipefail

# HomeRelay 安全升级 / 改配置自动回滚（WS1608 上以 root 执行）
# 用法：sudo ./safe-update.sh [--bin /path/new] [--config /path/client.toml] [--wait 60]
#
# 事务流程：候选校验 → flock 互斥 → 维护标记（巡检让路）→ 备份 .bak →
# 原子替换（同目录临时文件 + mv）→ 重启 → 持续观察窗验证 →
# 成功提交 / 失败回滚并再次验证。任一步异常（含被杀前的 trap）都尝试回滚。
# 健康信号：unit 持续 active 且（ss 可用时）存在到 server_addr 的已建立连接。
# HomeRelay 无 HTTP status 端点，不做 READY 接口假设。
# 注意：SSH 中断时本进程可能被杀；建议用 systemd-run 或 nohup 在设备本地执行。

NEW_BIN=""; NEW_CFG=""; WAIT_SECS="${WAIT_SECS:-60}"
BIN_DEST="${BIN_DEST:-/usr/local/bin/homerelay}"
CFG_DEST="${CFG_DEST:-/etc/homerelay/client.toml}"
UNIT="${UNIT:-homerelay-client.service}"
LOCK_FILE="${LOCK_FILE:-/run/ws1608-safe-update.lock}"
MAINT_FLAG="/run/ws1608-maintenance"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin) NEW_BIN="$2"; shift 2 ;;
    --config) NEW_CFG="$2"; shift 2 ;;
    --wait) WAIT_SECS="$2"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done
[[ -n "${NEW_BIN}" || -n "${NEW_CFG}" ]] || { echo "至少需指定 --bin 或 --config" >&2; exit 2; }
[[ -z "${NEW_BIN}" || -f "${NEW_BIN}" ]] || { echo "找不到新二进制: ${NEW_BIN}" >&2; exit 1; }
[[ -z "${NEW_CFG}" || -f "${NEW_CFG}" ]] || { echo "找不到新配置: ${NEW_CFG}" >&2; exit 1; }

# 候选校验：二进制须为 ARM ELF；配置须含非注释的 server_addr 且非占位符
if [[ -n "${NEW_BIN}" ]]; then
  magic="$(head -c 20 "${NEW_BIN}" | od -An -tx1 | tr -d ' \n')"
  [[ "${magic}" == 7f454c46* ]] || { echo "新二进制不是 ELF 文件" >&2; exit 1; }
  machine="${magic:36:4}"
  [[ "${machine}" == "2800" || "${machine}" == "0028" ]] || { echo "新二进制不是 ARM 架构 (e_machine=${machine})" >&2; exit 1; }
fi
if [[ -n "${NEW_CFG}" ]]; then
  addr="$(grep -E '^[[:space:]]*server_addr[[:space:]]*=' "${NEW_CFG}" | head -1 | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/')"
  [[ -n "${addr}" && "${addr}" != *"YOUR_SERVER_HOST"* ]] || { echo "新配置 server_addr 缺失或仍为占位符" >&2; exit 1; }
fi

exec 9>"${LOCK_FILE}"
flock -n 9 || { echo "已有 safe-update 在运行，退出" >&2; exit 1; }

BACKUP_BIN=0; BACKUP_CFG=0; COMMITTED=0
touch "${MAINT_FLAG}"

atomic_install() { # src dest mode
  local tmp="${2}.tmp.$$"
  install -m "$3" "$1" "${tmp}"
  mv -f "${tmp}" "$2"
}

verify_healthy() {
  systemctl is-active --quiet "${UNIT}" || return 1
  command -v ss >/dev/null 2>&1 || return 0
  [[ -r "${CFG_DEST}" ]] || return 0
  local addr host port ip
  addr="$(grep -E '^[[:space:]]*server_addr[[:space:]]*=' "${CFG_DEST}" | head -1 | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/')"
  [[ -n "${addr}" && "${addr}" == *:* ]] || return 0
  host="${addr%:*}"; port="${addr##*:}"
  ip="$(getent ahostsv4 "${host}" 2>/dev/null | awk 'NR==1{print $1}')"
  [[ -n "${ip}" ]] || ip="${host}"
  ss -tn state established "( dst ${ip}:${port} )" 2>/dev/null | grep -q ESTAB
}

rollback() {
  echo "[safe-update] 验证失败，正在自动回滚..." >&2
  (( BACKUP_BIN )) && atomic_install "${BIN_DEST}.bak" "${BIN_DEST}" 0755
  (( BACKUP_CFG )) && atomic_install "${CFG_DEST}.bak" "${CFG_DEST}" 0644
  if systemctl restart "${UNIT}"; then
    sleep 3
    if verify_healthy; then
      echo "[safe-update] 已回滚并验证健康" >&2
    else
      echo "[safe-update] 已回滚但健康验证未通过，请经救援 SSH 人工检查" >&2
    fi
  else
    echo "[safe-update] 回滚后重启失败，请经救援 SSH 人工检查" >&2
  fi
}

cleanup() {
  rm -f "${MAINT_FLAG}"
  if (( ! COMMITTED )); then rollback; fi
}
trap cleanup EXIT

[[ -n "${NEW_BIN}" && -f "${BIN_DEST}" ]] && { atomic_install "${BIN_DEST}" "${BIN_DEST}.bak" 0755; BACKUP_BIN=1; }
[[ -n "${NEW_CFG}" && -f "${CFG_DEST}" ]] && { atomic_install "${CFG_DEST}" "${CFG_DEST}.bak" 0644; BACKUP_CFG=1; }

[[ -n "${NEW_BIN}" ]] && atomic_install "${NEW_BIN}" "${BIN_DEST}" 0755
[[ -n "${NEW_CFG}" ]] && atomic_install "${NEW_CFG}" "${CFG_DEST}" 0644

systemctl restart "${UNIT}"

# 持续观察窗：整个 WAIT_SECS 内每 2 秒检查，任一时刻不健康且持续到窗末才判失败；
# 要求最后连续 3 次检查健康，避免刚 active 就误报成功。
elapsed=0; streak=0
while (( elapsed < WAIT_SECS )); do
  sleep 2; elapsed=$((elapsed + 2))
  if verify_healthy; then streak=$((streak + 1)); else streak=0; fi
  min_obs=$(( WAIT_SECS < 10 ? WAIT_SECS : 10 ))
  if (( streak >= 3 && elapsed >= min_obs )); then
    COMMITTED=1
    echo "[safe-update] ${UNIT} 持续健康（观察 ${elapsed}s），升级成功。"
    exit 0
  fi
done

echo "[safe-update] 观察窗 ${WAIT_SECS}s 内未达到持续健康" >&2
exit 1
