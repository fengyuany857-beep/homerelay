#!/usr/bin/env bash
set -euo pipefail

# HomeRelay 安全升级 / 改配置自动回滚（WS1608 上以 root 执行）
# 用法：sudo ./safe-update.sh [--bin /path/new] [--config /path/client.toml] [--wait 60]
#
# 事务流程：候选校验 → flock 互斥 → 维护标记（巡检让路）→ 备份 .bak →
# 原子替换（同目录临时文件 + mv）→ 重启 → 持续观察窗验证 →
# 成功提交 / 失败回滚并再次验证。任一步异常（含被杀前的 trap）都尝试回滚。
# 健康信号：共享 health-lib.sh（/status READY + 心跳新鲜度为主信号）。
# 事务记录持久化在 /var/lib/ws1608/update-txn：断电/SIGKILL 后由
# ws1608-update-recover.service（开机）或下次运行 --recover 自动回滚未完成事务。
# SSH 中断防护：建议用 systemd-run 在设备本地执行本脚本。

NEW_BIN=""; NEW_CFG=""; WAIT_SECS="${WAIT_SECS:-60}"
BIN_DEST="${BIN_DEST:-/usr/local/bin/homerelay}"
CFG_DEST="${CFG_DEST:-/etc/homerelay/client.toml}"
UNIT="${UNIT:-homerelay-client.service}"
LOCK_FILE="${LOCK_FILE:-/run/ws1608-safe-update.lock}"
MAINT_FLAG="/run/ws1608-maintenance"
TXN_FILE="${TXN_FILE:-/var/lib/ws1608/update-txn}"
source "$(dirname "${BASH_SOURCE[0]}")/health-lib.sh"

if [[ "${1:-}" == "--recover" ]]; then
  exec 9>"${LOCK_FILE}"
  flock -w 30 9 || { echo "[safe-update] 无法获取更新锁，恢复中止" >&2; exit 1; }
  if [[ ! -f "${TXN_FILE}" ]]; then
    echo "[safe-update] 无未完成事务"; exit 0
  fi
  echo "[safe-update] 发现未完成事务，执行恢复回滚" >&2
  # shellcheck disable=SC1090
  source "${TXN_FILE}"
  ok=1
  if [[ "${TXN_BACKUP_BIN:-0}" == 1 ]]; then
    if [[ -f "${BIN_DEST}.bak" ]]; then
      install -m 0755 "${BIN_DEST}.bak" "${BIN_DEST}.tmp.$$" && mv -f "${BIN_DEST}.tmp.$$" "${BIN_DEST}" || ok=0
    else echo "[safe-update] 二进制备份缺失，无法恢复" >&2; ok=0; fi
  fi
  if [[ "${TXN_BACKUP_CFG:-0}" == 1 ]]; then
    if [[ -f "${CFG_DEST}.bak" ]]; then
      install -m 0644 "${CFG_DEST}.bak" "${CFG_DEST}.tmp.$$" && mv -f "${CFG_DEST}.tmp.$$" "${CFG_DEST}" || ok=0
    else echo "[safe-update] 配置备份缺失，无法恢复" >&2; ok=0; fi
  fi
  if (( ok )); then
    if systemctl restart "${UNIT}"; then
      sleep 3
      hr_healthy "${CFG_DEST}" || { echo "[safe-update] 恢复后健康验证未通过（未知亦不算通过）" >&2; ok=0; }
    else
      echo "[safe-update] 恢复后重启失败" >&2; ok=0
    fi
  fi
  if (( ok )); then
    rm -f "${TXN_FILE}"
    echo "[safe-update] 恢复完成并验证健康，事务记录已清除" >&2
    exit 0
  fi
  echo "[safe-update] 恢复未确认有效，保留事务记录，请经救援 SSH 人工处理" >&2
  exit 1
fi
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
if [[ -f "${TXN_FILE}" ]]; then
  echo "错误：存在上一次未完成的更新事务，先运行 safe-update.sh --recover 处理，拒绝覆盖良好备份" >&2
  exit 1
fi

BACKUP_BIN=0; BACKUP_CFG=0; COMMITTED=0; MAINT_CREATED=0
[[ -e "${MAINT_FLAG}" ]] || { touch "${MAINT_FLAG}"; MAINT_CREATED=1; }

atomic_install() { # src dest mode
  local tmp="${2}.tmp.$$"
  install -m "$3" "$1" "${tmp}"
  mv -f "${tmp}" "$2"
}

verify_healthy() { hr_healthy "${CFG_DEST}"; }

rollback() {
  echo "[safe-update] 验证失败，正在自动回滚..." >&2
  (( BACKUP_BIN )) && atomic_install "${BIN_DEST}.bak" "${BIN_DEST}" 0755
  (( BACKUP_CFG )) && atomic_install "${CFG_DEST}.bak" "${CFG_DEST}" 0644
  # 返回 0 = 已回滚且健康验证通过；1 = 重启失败或回滚后仍未通过。
  if ! systemctl restart "${UNIT}"; then
    echo "[safe-update] 回滚后重启失败，请经救援 SSH 人工检查" >&2
    return 1
  fi
  sleep 3
  if verify_healthy; then
    echo "[safe-update] 已回滚并验证健康" >&2
    return 0
  fi
  echo "[safe-update] 已回滚但健康验证未通过，请经救援 SSH 人工检查" >&2
  return 1
}

cleanup() {
  # 未提交则回滚；只有回滚并验证健康后才清除事务记录。
  # 回滚未确认有效时保留事务记录，供开机 ws1608-update-recover.service 或 --recover 兜底。
  if (( COMMITTED )); then
    rm -f "${TXN_FILE}"
  elif rollback; then
    rm -f "${TXN_FILE}"
  else
    echo "[safe-update] 已保留事务记录 ${TXN_FILE}，开机恢复或 --recover 将再次尝试" >&2
  fi
  (( MAINT_CREATED )) && rm -f "${MAINT_FLAG}"
  return 0
}
trap cleanup EXIT

[[ -n "${NEW_BIN}" && -f "${BIN_DEST}" ]] && { atomic_install "${BIN_DEST}" "${BIN_DEST}.bak" 0755; BACKUP_BIN=1; }
[[ -n "${NEW_CFG}" && -f "${CFG_DEST}" ]] && { atomic_install "${CFG_DEST}" "${CFG_DEST}.bak" 0644; BACKUP_CFG=1; }

mkdir -p "$(dirname "${TXN_FILE}")"
printf 'TXN_BACKUP_BIN=%s\nTXN_BACKUP_CFG=%s\n' "${BACKUP_BIN}" "${BACKUP_CFG}" > "${TXN_FILE}.tmp"
mv -f "${TXN_FILE}.tmp" "${TXN_FILE}"
sync
[[ -n "${NEW_BIN}" ]] && atomic_install "${NEW_BIN}" "${BIN_DEST}" 0755
[[ -n "${NEW_CFG}" ]] && atomic_install "${NEW_CFG}" "${CFG_DEST}" 0644

systemctl restart "${UNIT}"

# 持续观察窗：完整观察 WAIT_SECS（默认 60 秒），窗末连续 3 次健康才提交。
elapsed=0; streak=0
while (( elapsed <= WAIT_SECS )); do
  sleep 2; elapsed=$((elapsed + 2))
  if verify_healthy; then streak=$((streak + 1)); else streak=0; fi
  if (( streak >= 3 && elapsed >= WAIT_SECS )); then
    COMMITTED=1
    echo "[safe-update] ${UNIT} 持续健康（观察 ${elapsed}s），升级成功。"
    exit 0
  fi
done

echo "[safe-update] 观察窗 ${WAIT_SECS}s 内未达到持续健康" >&2
exit 1
