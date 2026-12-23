#!/usr/bin/env bash
set -euo pipefail

# WS1608 部署前只读环境体检脚本（不做任何系统修改）

echo "=== 系统与硬件 ==="
uname -a
cat /etc/os-release | grep -E '^(PRETTY_NAME|VERSION_ID)=' || true
free -h
df -h /

echo "=== 网络与拥塞控制 ==="
sysctl net.ipv4.tcp_available_congestion_control 2>/dev/null || true
sysctl net.ipv4.tcp_congestion_control 2>/dev/null || true
sysctl net.core.default_qdisc 2>/dev/null || true

echo "=== LED 路径检查 ==="
if [[ -d /sys/class/leds ]]; then
  ls -1 /sys/class/leds/
  for led in onecloud:red:alive onecloud:blue:alive onecloud:green:alive; do
    p="/sys/class/leds/${led}"
    if [[ -d "${p}" ]]; then
      echo "  ${led}: max_brightness=$(cat "${p}/max_brightness" 2>/dev/null || echo '?') trigger=$(cat "${p}/trigger" 2>/dev/null || echo '?')"
    else
      echo "  ${led}: [缺失]"
    fi
  done
else
  echo "  /sys/class/leds 不存在"
fi

echo "=== 硬件看门狗 ==="
ls -la /dev/watchdog* 2>/dev/null || echo "  未发现 /dev/watchdog 设备"

echo "=== 现有 HomeRelay / Rescue SSH 状态 ==="
systemctl status homerelay-client.service --no-pager -n 3 2>/dev/null || echo "  homerelay-client.service 未安装"
systemctl status ws1608-rescue-ssh.service --no-pager -n 3 2>/dev/null || echo "  ws1608-rescue-ssh.service 未安装"
systemctl status homerelay-healthcheck.timer --no-pager -n 3 2>/dev/null || echo "  homerelay-healthcheck.timer 未安装"

echo "=== eMMC 健康（只读）==="
for d in /sys/block/mmcblk*/device; do
  [[ -d "${d}" ]] || continue
  echo "  ${d}: name=$(cat "${d}/name" 2>/dev/null || echo '?') life_time=$(cat "${d}/life_time" 2>/dev/null || echo '不支持') pre_eol=$(cat "${d}/pre_eol_info" 2>/dev/null || echo '不支持')"
done
dmesg 2>/dev/null | grep -iE 'mmc.*(error|timeout|crc)' | tail -5 || echo "  dmesg 无 mmc 错误记录（或无权限读取）"
