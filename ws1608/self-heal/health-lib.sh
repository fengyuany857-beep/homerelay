#!/usr/bin/env bash
# HomeRelay 共享健康判定（healthcheck 与 safe-update 共用同一套逻辑）
# 主信号：client.toml 配置了 status_listen 时，查回环 GET /status，
#         要求 state=READY 且 last_heartbeat_age_secs <= HB_MAX_AGE（默认 90）。
# 辅信号：未配置 status_listen 时，unit active + ss 已建立连接（仅诊断级）。
# 用法：source 本文件后调用 hr_healthy [client_toml]

HB_MAX_AGE="${HB_MAX_AGE:-90}"

hr_parse_toml_str() { # file key -> value
  grep -E "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null | head -1 \
    | sed -E 's/.*=[[:space:]]*"([^"]+)".*/\1/'
}

hr_status_healthy() { # client_toml; 返回 0 健康 / 1 不健康 / 2 未配置 status
  local toml="${1:-/etc/homerelay/client.toml}" listen body age
  [[ -r "${toml}" ]] || return 2
  listen="$(hr_parse_toml_str "${toml}" status_listen)"
  [[ -n "${listen}" ]] || return 2
  body="$(curl -fsS --max-time 3 "http://${listen}/status" 2>/dev/null)" || return 1
  grep -q '"state":"READY"' <<<"${body}" || return 1
  age="$(sed -nE 's/.*"last_heartbeat_age_secs":([0-9]+).*/\1/p' <<<"${body}")"
  [[ -n "${age}" ]] || return 1
  (( age <= HB_MAX_AGE ))
}

hr_ss_connected() { # client_toml; 返回 0 已连接 / 1 未连接 / 2 无法判定(未知)
  local toml="${1:-/etc/homerelay/client.toml}" addr host port ip
  command -v ss >/dev/null 2>&1 || return 2
  [[ -r "${toml}" ]] || return 2
  addr="$(hr_parse_toml_str "${toml}" server_addr)"
  [[ -n "${addr}" && "${addr}" == *:* ]] || return 2
  host="${addr%:*}"; port="${addr##*:}"
  ip="$(getent ahostsv4 "${host}" 2>/dev/null | awk 'NR==1{print $1}')"
  [[ -n "${ip}" ]] || ip="${host}"
  # 注意：单状态筛选时 iproute2 隐藏 State 列，不能 grep ESTAB；用 -H 去表头后数行
  [[ -n "$(ss -tnH state established dst "${ip}:${port}" 2>/dev/null)" ]]
}

# 返回 0 健康 / 1 不健康 / 2 未知（无 status 且 ss 无法判定）
# 调用方纪律：巡检对未知只记录不重启；safe-update 对未知一律不提交。
hr_healthy() { # [client_toml]
  local toml="${1:-/etc/homerelay/client.toml}" rc=0
  systemctl is-active --quiet homerelay-client.service || return 1
  hr_status_healthy "${toml}" || rc=$?
  if (( rc == 0 )); then return 0; fi
  if (( rc == 1 )); then return 1; fi
  hr_ss_connected "${toml}"
}
