#!/bin/sh
# HomeRelay 出口 IP 信誉自查脚本
# 仅使用公开 DNSBL 查询（无需 API key、无需任何密钥），不发送任何秘密。
#
# 用法:
#   scripts/check-ip-reputation.sh [公网 IPv4]
#   不传 IP 时自动通过 DNS/HTTPS 获取本机公网出口 IPv4。
#
# 退出码:
#   0  全部 DNSBL 查询正常且未命中
#   1  至少命中一个黑名单（即使同时存在查询失败，也以命中优先）
#   2  用法错误、IP 非法、缺少 dig/host 等本机工具
#   3  没有命中，但至少一个 DNSBL 查询失败（与命中明确区分）
#
# 黑名单:
#   Spamhaus ZEN      : zen.spamhaus.org
#   Barracuda         : b.barracudacentral.org

set -u

ZONES="zen.spamhaus.org b.barracudacentral.org"

usage() {
  echo "用法: $0 [公网 IPv4]" >&2
  echo "示例: $0 203.0.113.10" >&2
}

zone_label() {
  case "$1" in
    zen.spamhaus.org) echo "Spamhaus ZEN" ;;
    b.barracudacentral.org) echo "Barracuda" ;;
    *) echo "$1" ;;
  esac
}

DIG=""
HOST=""
if command -v dig >/dev/null 2>&1; then
  DIG="$(command -v dig)"
fi
if command -v host >/dev/null 2>&1; then
  HOST="$(command -v host)"
fi

if [ -z "$DIG" ] && [ -z "$HOST" ]; then
  echo "错误: 未找到 dig 或 host 命令，无法执行 DNSBL 查询。" >&2
  echo "请先安装 bind9-dnsutils（提供 dig）或 bind9-host（提供 host）后重试。" >&2
  exit 2
fi

valid_ipv4() {
  _ip="$1"
  case "$_ip" in
    ''|.*|*.|*..*|*[!0-9.]*) return 1 ;;
  esac
  _old_ifs="$IFS"
  IFS=.
  # shellcheck disable=SC2086
  set -- $_ip
  IFS="$_old_ifs"
  if [ "$#" -ne 4 ]; then
    return 1
  fi
  for _oct in "$@"; do
    case "$_oct" in
      ''|*[!0-9]*) return 1 ;;
    esac
    while :; do
      case "$_oct" in
        0?*) _oct="${_oct#0}" ;;
        *) break ;;
      esac
    done
    if [ "${#_oct}" -gt 3 ] || [ "$_oct" -gt 255 ]; then
      return 1
    fi
  done
  return 0
}

reverse_ipv4() {
  _rev_ip="$1"
  _old_ifs="$IFS"
  IFS=.
  # shellcheck disable=SC2086
  set -- $_rev_ip
  IFS="$_old_ifs"
  printf '%s.%s.%s.%s' "$4" "$3" "$2" "$1"
}

fetch_public_ip() {
  _found=""
  if [ -n "$DIG" ]; then
    _found="$("$DIG" +short +time=5 +tries=1 myip.opendns.com @resolver1.opendns.com 2>/dev/null \
      | tr -d '\r' | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/{print; exit}')"
  fi
  if [ -z "$_found" ] && [ -n "$HOST" ]; then
    _found="$("$HOST" -W 5 myip.opendns.com resolver1.opendns.com 2>/dev/null \
      | sed -n 's/.*has address //p' \
      | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/{print; exit}')"
  fi
  if [ -z "$_found" ] && command -v curl >/dev/null 2>&1; then
    _found="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null | tr -d '[:space:]')"
  fi
  if [ -z "$_found" ] && command -v wget >/dev/null 2>&1; then
    _found="$(wget -q -T 5 -O - https://api.ipify.org 2>/dev/null | tr -d '[:space:]')"
  fi
  printf '%s' "$_found"
}

# 查询单个 DNSBL A 记录。
# 返回: 0=clean, 1=hit（结果在 QUERY_RESULT="hit <ip>"）, 3=query failure
query_dnsbl() {
  _qname="$1"
  QUERY_RESULT=""

  if [ -n "$DIG" ]; then
    _out="$("$DIG" +time=5 +tries=1 +cmd A "$_qname" 2>&1)"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
      QUERY_RESULT="dig 退出码 $_rc"
      return 3
    fi
    _status="$(printf '%s\n' "$_out" | sed -n 's/.*status: *\([A-Z0-9]*\).*/\1/p' | head -n 1)"
    if [ -z "$_status" ]; then
      # 兼容只输出地址行的精简实现（类似 dig +short）或直接输出 NXDOMAIN。
      if printf '%s\n' "$_out" | grep -q 'NXDOMAIN'; then
        QUERY_RESULT="clean"
        return 0
      fi
      _addrs="$(printf '%s\n' "$_out" | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/{print}')"
      if [ -z "$_addrs" ]; then
        if [ -z "$(printf '%s' "$_out" | tr -d '[:space:]')" ]; then
          QUERY_RESULT="clean"
          return 0
        fi
        QUERY_RESULT="无法解析 dig 输出"
        return 3
      fi
    else
      case "$_status" in
        NXDOMAIN)
          QUERY_RESULT="clean"
          return 0
          ;;
        NOERROR)
          _addrs="$(printf '%s\n' "$_out" | awk '
            /^;; ANSWER SECTION:/{f=1; next}
            /^;; /{f=0}
            f && $4=="A" {print $5}
          ')"
          if [ -z "$_addrs" ]; then
            QUERY_RESULT="clean"
            return 0
          fi
          ;;
        *)
          QUERY_RESULT="DNS status $_status"
          return 3
          ;;
      esac
    fi
  else
    _out="$("$HOST" -W 5 -t A "$_qname" 2>&1)"
    _rc=$?
    if printf '%s\n' "$_out" | grep -Eiq 'not found: 3|NXDOMAIN'; then
      QUERY_RESULT="clean"
      return 0
    fi
    if printf '%s\n' "$_out" | grep -q 'has address'; then
      _addrs="$(printf '%s\n' "$_out" | sed -n 's/.*has address //p')"
    elif [ "$_rc" -ne 0 ] || printf '%s\n' "$_out" | grep -Eiq 'not found|SERVFAIL|timed out'; then
      QUERY_RESULT="host 退出码 $_rc"
      return 3
    else
      QUERY_RESULT="无法解析 host 输出"
      return 3
    fi
  fi

  _hit=""
  for _addr in $_addrs; do
    case "$_addr" in
      127.255.255.*)
        QUERY_RESULT="DNSBL 查询被拒绝或限流 ($_addr)"
        return 3
        ;;
      127.*)
        _hit="$_addr"
        ;;
    esac
  done
  if [ -n "$_hit" ]; then
    QUERY_RESULT="hit $_hit"
    return 1
  fi
  QUERY_RESULT="非预期应答 ($_addrs)"
  return 3
}

if [ "$#" -gt 1 ]; then
  usage
  exit 2
fi

IP="${1:-}"
if [ -z "$IP" ]; then
  echo "未提供 IP，正在自动获取本机公网出口 IP..."
  IP="$(fetch_public_ip)"
  if [ -z "$IP" ]; then
    echo "错误: 无法自动获取公网出口 IP（DNS/HTTPS 均不可用）。请显式传入 IP。" >&2
    exit 2
  fi
fi

case "$IP" in
  *:*)
    echo "错误: DNSBL 查询当前仅支持 IPv4 地址（收到 IPv6: $IP）。" >&2
    exit 2
    ;;
esac

if ! valid_ipv4 "$IP"; then
  echo "错误: 非法 IPv4 地址: $IP" >&2
  usage
  exit 2
fi

REV="$(reverse_ipv4 "$IP")"
echo "出口 IP: $IP"
echo "查询方式: $([ -n "$DIG" ] && echo "dig ($DIG)" || echo "host ($HOST)")"

LISTED=0
ERRORS=0
TOTAL=0

for zone in $ZONES; do
  TOTAL=$((TOTAL + 1))
  label="$(zone_label "$zone")"
  query_dnsbl "${REV}.${zone}"
  rc=$?
  case "$rc" in
    0)
      printf '[CLEAN] %s (%s): 未命中\n' "$label" "$zone"
      ;;
    1)
      printf '[HIT]   %s (%s): 命中黑名单 %s\n' "$label" "$zone" "${QUERY_RESULT#hit }"
      LISTED=$((LISTED + 1))
      ;;
    *)
      printf '[ERROR] %s (%s): 查询失败 - %s\n' "$label" "$zone" "$QUERY_RESULT"
      ERRORS=$((ERRORS + 1))
      ;;
  esac
done

printf '\n汇总: 共 %d 个 DNSBL，命中 %d 个，查询失败 %d 个。\n' "$TOTAL" "$LISTED" "$ERRORS"

if [ "$LISTED" -gt 0 ]; then
  echo "结果: 出口 IP 已被列入黑名单（exit 1）。"
  exit 1
fi
if [ "$ERRORS" -gt 0 ]; then
  echo "结果: 查询存在失败项，无法确认全部清白（exit 3）。"
  exit 3
fi
echo "结果: 所有查询正常，出口 IP 未命中已知黑名单（exit 0）。"
exit 0
