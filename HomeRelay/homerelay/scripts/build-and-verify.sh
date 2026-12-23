#!/usr/bin/env bash
set -euo pipefail

# HomeRelay 可复现构建、交叉编译、制品验证与双 profile 本机实测脚本
# 需在已安装 rust-toolchain.toml 所钉版 Rust 工具链的宿主机上执行。
# 任一步骤（含 ELF 校验工具本身）失败均以非零退出；Cargo.lock 缺失或不一致时拒绝继续。

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/../dist"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

cd "${ROOT_DIR}"

TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
export CARGO_NET_OFFLINE=true

echo "=== 1. 检查工具链与目标 ==="
rustc --version
cargo --version
for target in armv7-unknown-linux-musleabihf x86_64-unknown-linux-musl; do
  if ! rustup target list --installed | grep -qx "${target}"; then
    rustup target add "${target}" || fail "无法安装 Rust 目标 ${target}"
  fi
done
rustup target list --installed
echo "CARGO_TARGET_DIR=${TARGET_DIR}"

echo "=== 2. Cargo.lock 存在性与一致性检查（禁止静默生成） ==="
if [[ ! -f Cargo.lock ]]; then
  fail "Cargo.lock 缺失：拒绝自动 generate-lockfile，以避免破坏可复现构建"
fi
if ! cargo metadata --locked --format-version 1 >/dev/null; then
  fail "Cargo.lock 与 Cargo.toml 不一致（cargo metadata --locked 失败）；拒绝继续"
fi
echo "OK: Cargo.lock 存在且与 Cargo.toml 一致（--locked 元数据校验通过）"

echo "=== 3. 格式化、静态检查与 musl 目标测试（全部 --locked 真实执行） ==="
if ! cargo fmt --check; then
  fail "cargo fmt --check 失败"
fi
echo "OK: cargo fmt --check 退出码 0"

if ! cargo clippy --all-targets --locked -- -D warnings; then
  fail "cargo clippy --all-targets --locked -- -D warnings 失败"
fi
echo "OK: cargo clippy --all-targets --locked -- -D warnings 退出码 0"

if ! cargo test --locked --target x86_64-unknown-linux-musl; then
  fail "cargo test --locked --target x86_64-unknown-linux-musl 失败"
fi
echo "OK: cargo test --locked --target x86_64-unknown-linux-musl 退出码 0"

echo "=== 4. 依赖树审计（--locked；出现原生构建依赖即非零退出） ==="
DENY_RE='^(openssl-sys|openssl|ring|aws-lc-rs|aws-lc-sys|cc|cmake|bindgen|pkg-config|native-tls|libz-sys)$'
for target in armv7-unknown-linux-musleabihf x86_64-unknown-linux-musl; do
  tree_tmp="$(mktemp)"
  pkgs_tmp="$(mktemp)"
  if ! cargo tree --locked --target "${target}" --prefix none -e features >"${tree_tmp}"; then
    rm -f "${tree_tmp}" "${pkgs_tmp}"
    fail "cargo tree --locked --target ${target} 失败"
  fi
  if ! awk '$2 ~ /^v/ {print $1}' "${tree_tmp}" | sort -u >"${pkgs_tmp}"; then
    rm -f "${tree_tmp}" "${pkgs_tmp}"
    fail "解析 ${target} 依赖树失败"
  fi
  denied="$(awk -v re="${DENY_RE}" '$0 ~ re {print}' "${pkgs_tmp}")"
  if [[ -n "${denied}" ]]; then
    echo "发现被禁止的原生构建依赖: ${denied}" >&2
    rm -f "${tree_tmp}" "${pkgs_tmp}"
    fail "依赖树审计失败（${target}）"
  fi
  crate_count="$(wc -l < "${pkgs_tmp}")"
  rm -f "${tree_tmp}" "${pkgs_tmp}"
  echo "OK: ${target} 依赖树共 ${crate_count} 个唯一 crate，无 openssl-sys/ring/aws-lc-rs/cc 等原生构建依赖"
done

echo "=== 5. 双架构静态 release 构建（opt-level = z，--locked） ==="
if ! cargo build --release --locked --target armv7-unknown-linux-musleabihf; then
  fail "ARMv7 release --locked 构建失败"
fi
if ! cargo build --release --locked --target x86_64-unknown-linux-musl; then
  fail "x86_64 release --locked 构建失败"
fi

mkdir -p "${DIST_DIR}"
cp "${TARGET_DIR}/armv7-unknown-linux-musleabihf/release/homerelay" "${DIST_DIR}/homerelay-linux-armv7-musl"
cp "${TARGET_DIR}/x86_64-unknown-linux-musl/release/homerelay" "${DIST_DIR}/homerelay-linux-x86_64-musl"
echo "OK: 已复制双架构 release 制品到 ${DIST_DIR}"

echo "=== 6. ELF 制品校验（逐项判定，失败非零退出；校验工具失败同样非零） ==="
ELF_VALIDATOR="${ROOT_DIR}/scripts/validate-elf.py"
[[ -f "${ELF_VALIDATOR}" ]] || fail "缺少 ELF 校验脚本: ${ELF_VALIDATOR}"
command -v python3 >/dev/null 2>&1 || fail "缺少 python3，无法运行 ELF 校验工具"
echo "ELF 校验工具: python3 $(python3 --version 2>&1) + ${ELF_VALIDATOR}（纯标准库解析 ELF，不依赖 readelf/llvm-readelf）"
if command -v file >/dev/null 2>&1; then
  echo "辅助工具: $(file --version 2>&1 | head -n 1)"
fi

check_artifact() {
  local bin="$1"
  local kind="$2"
  [[ -f "${bin}" ]] || fail "制品不存在: ${bin}"
  echo "--- ${bin} ---"
  if command -v file >/dev/null 2>&1; then
    if ! file "${bin}"; then
      fail "file 工具无法读取制品: ${bin}"
    fi
  fi
  if ! python3 "${ELF_VALIDATOR}" "${bin}" "${kind}"; then
    fail "ELF 校验失败（工具或属性判定不通过）: ${bin} (${kind})"
  fi
  if ! bytes="$(wc -c < "${bin}")"; then
    fail "无法统计制品字节数: ${bin}"
  fi
  echo "bytes=${bytes}"
  if ! sha256sum "${bin}"; then
    fail "sha256sum 失败: ${bin}"
  fi
}

check_artifact "${DIST_DIR}/homerelay-linux-armv7-musl" armv7
check_artifact "${DIST_DIR}/homerelay-linux-x86_64-musl" x86_64

echo "=== 7. QEMU ARM 用户态冒烟（仿真；缺失时明确跳过、不冒充通过） ==="
QEMU_BIN=""
for cand in qemu-arm qemu-arm-static; do
  if command -v "${cand}" >/dev/null 2>&1; then
    QEMU_BIN="${cand}"
    break
  fi
done
if [[ -n "${QEMU_BIN}" ]]; then
  echo "使用 ${QEMU_BIN}（仿真，非 WS1608 实机）执行 ARM --help 冒烟"
  qemu_log="$(mktemp)"
  set +e
  "${QEMU_BIN}" "${DIST_DIR}/homerelay-linux-armv7-musl" --help >"${qemu_log}" 2>&1
  qemu_rc=$?
  set -e
  if [[ ${qemu_rc} -ne 0 ]]; then
    echo "QEMU（仿真）ARM --help 退出码 ${qemu_rc}，输出：" >&2
    cat "${qemu_log}" >&2 || true
    rm -f "${qemu_log}"
    fail "QEMU（仿真）ARM 冒烟失败"
  fi
  echo "OK: QEMU（仿真）ARM --help 退出码 0，输出前 12 行："
  head -n 12 "${qemu_log}"
  rm -f "${qemu_log}"
else
  echo "SKIPPED（仿真冒烟）：未找到 qemu-arm 或 qemu-arm-static；未执行 ARM 用户态仿真，不冒充通过。"
fi

echo "=== 8. 双 profile 体积与 x86_64 musl 本机运行指标实测（非 WS1608 实机） ==="
if ! bash "${ROOT_DIR}/scripts/measure-profiles.sh"; then
  fail "双 profile 本机实测失败"
fi

echo "=== 9. 更新 SHA256SUMS ==="
(
  cd "${DIST_DIR}"
  sha256sum homerelay-linux-armv7-musl homerelay-linux-x86_64-musl \
    server.toml client.toml homerelay-client.service homerelay-server.service \
    README.md PROTOCOL.md TEST-REPORT.md > SHA256SUMS
) || fail "更新 SHA256SUMS 失败"

echo "构建与验证完成，输出位于 ${DIST_DIR}"
