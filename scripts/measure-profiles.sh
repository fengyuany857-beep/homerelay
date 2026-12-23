#!/usr/bin/env bash
set -euo pipefail

# HR-04 双 profile（debug/release）体积与 x86_64 musl 本机运行指标实测。
# 仅绑定回环地址、使用临时目录中的明显测试专用 PSK；数据仅作本机参考，非 WS1608 实机结果。

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
cd "${ROOT_DIR}"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

command -v python3 >/dev/null 2>&1 || fail "缺少 python3，无法执行本机运行测量"

echo "=== 双 profile 构建（x86_64-unknown-linux-musl，--locked） ==="
cargo build --locked --target x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl

DEBUG_BIN="${TARGET_DIR}/x86_64-unknown-linux-musl/debug/homerelay"
RELEASE_BIN="${TARGET_DIR}/x86_64-unknown-linux-musl/release/homerelay"
[[ -x "${DEBUG_BIN}" ]] || fail "缺少 debug 制品: ${DEBUG_BIN}"
[[ -x "${RELEASE_BIN}" ]] || fail "缺少 release 制品: ${RELEASE_BIN}"

python3 "${ROOT_DIR}/scripts/measure-profiles.py" \
  --debug-bin "${DEBUG_BIN}" \
  --release-bin "${RELEASE_BIN}"
