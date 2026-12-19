#!/usr/bin/env bash
set -euo pipefail

# Reproducible Firecracker guest kernel fetcher for Linux x86_64 and aarch64.
# Fetches official Firecracker CI v1.10 vmlinux (or HTTPS WARDLINE_KERNEL_URL override),
# validates kernel binary magic (rejecting HTML/404/corrupt downloads fail-closed),
# and enforces pinned SHA-256 verification fail-closed.

usage() {
  cat <<'EOF'
Usage: images/fetch-kernel.sh [arch] [output_path]

Arguments:
  arch         Target architecture: x86_64|x64 or aarch64|arm64 (default: host uname -m)
  output_path  Destination file path (default: ./images/out-<canon_arch>/vmlinux)

Environment variables:
  WARDLINE_KERNEL_URL     Optional custom HTTPS kernel download URL override (requires WARDLINE_KERNEL_SHA256)
  WARDLINE_KERNEL_SHA256  Expected 64-hex SHA-256 digest (required for custom URLs; defaults to pinned official digest)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

RAW_ARCH="${1:-$(uname -m)}"
case "${RAW_ARCH}" in
  x86_64|x64|amd64)
    FC_ARCH="x86_64"
    CANON_ARCH="x64"
    ;;
  aarch64|arm64)
    FC_ARCH="aarch64"
    CANON_ARCH="arm64"
    ;;
  *)
    echo "[wardline-kernel] Unsupported architecture: '${RAW_ARCH}' (expected x86_64|x64 or aarch64|arm64)" >&2
    exit 1
    ;;
esac

OUT_PATH="${2:-./images/out-${CANON_ARCH}/vmlinux}"
OUT_DIR="$(dirname "${OUT_PATH}")"
mkdir -p "${OUT_DIR}"

DEFAULT_SHA256_X86_64="22847375721aceea63d934c28f2dfce4670b6f52ec904fae19f5145a970c1e65"
DEFAULT_SHA256_AARCH64="eb5d95ac8a67f7a86acf0cb35625633713ad5170b56de8617808d0e18bb832ec"

DEFAULT_URL="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/${FC_ARCH}/vmlinux-5.10.223"
if [[ "${FC_ARCH}" == "aarch64" ]]; then
  DEFAULT_SHA256="${DEFAULT_SHA256_AARCH64}"
else
  DEFAULT_SHA256="${DEFAULT_SHA256_X86_64}"
fi

if [[ -n "${WARDLINE_KERNEL_URL:-}" ]]; then
  KERNEL_URL="${WARDLINE_KERNEL_URL}"
  if [[ -z "${WARDLINE_KERNEL_SHA256:-}" ]]; then
    echo "[wardline-kernel] Fail-closed: WARDLINE_KERNEL_SHA256 is required when WARDLINE_KERNEL_URL is set" >&2
    exit 1
  fi
  EXPECTED_SHA256="${WARDLINE_KERNEL_SHA256}"
else
  KERNEL_URL="${DEFAULT_URL}"
  EXPECTED_SHA256="${WARDLINE_KERNEL_SHA256:-${DEFAULT_SHA256}}"
fi

if [[ "${KERNEL_URL}" != https://* ]]; then
  echo "[wardline-kernel] Fail-closed: kernel URL must use https:// (got '${KERNEL_URL}')" >&2
  exit 1
fi

EXPECTED_SHA256="$(printf '%s' "${EXPECTED_SHA256}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
SHA256_RE='^[0-9a-f]{64}$'
if [[ ! "${EXPECTED_SHA256}" =~ ${SHA256_RE} ]]; then
  echo "[wardline-kernel] Fail-closed: expected SHA-256 must be 64 hex characters (got '${EXPECTED_SHA256}')" >&2
  exit 1
fi

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print $1}'
  else
    echo "[wardline-kernel] Neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

TMP_FILE="$(mktemp "${OUT_DIR}/.vmlinux.fetch.XXXXXX")"
trap 'rm -f "${TMP_FILE}"' EXIT

echo "[wardline-kernel] Downloading ${FC_ARCH} kernel from ${KERNEL_URL}..."
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 "${KERNEL_URL}" -o "${TMP_FILE}"
elif command -v wget >/dev/null 2>&1; then
  wget -q --https-only --secure-protocol=TLSv1_2 -O "${TMP_FILE}" "${KERNEL_URL}"
else
  echo "[wardline-kernel] Neither curl nor wget is available to fetch guest kernel" >&2
  exit 1
fi

FILE_SIZE="$(wc -c < "${TMP_FILE}" | tr -d '[:space:]')"
if [[ -z "${FILE_SIZE}" || "${FILE_SIZE}" -lt 64 ]]; then
  echo "[wardline-kernel] Fail-closed: downloaded file is too small (${FILE_SIZE:-0} bytes)" >&2
  exit 1
fi

MAGIC_HEX="$(od -An -tx1 -N4 "${TMP_FILE}" | tr -d ' \n\r\t')"
VALID_MAGIC=0
if [[ "${MAGIC_HEX}" == "7f454c46" ]]; then
  # Uncompressed ELF kernel (\x7fELF) — standard on x86_64 and ELF-bootable builds.
  VALID_MAGIC=1
elif [[ "${FC_ARCH}" == "aarch64" ]]; then
  # Firecracker CI aarch64 kernels use the Linux ARM64 Image boot header with
  # magic "ARM\x64" (0x644d5241 little-endian -> bytes 41 52 4d 64) at offset 0x38 (56).
  ARM64_MAGIC_HEX="$(od -An -tx1 -j56 -N4 "${TMP_FILE}" | tr -d ' \n\r\t')"
  if [[ "${ARM64_MAGIC_HEX}" == "41524d64" ]]; then
    VALID_MAGIC=1
  fi
fi

if [[ "${VALID_MAGIC}" -ne 1 ]]; then
  echo "[wardline-kernel] Fail-closed: downloaded artifact failed kernel magic verification (arch=${FC_ARCH}, head_magic=0x${MAGIC_HEX})" >&2
  exit 1
fi

ACTUAL_SHA256="$(compute_sha256 "${TMP_FILE}" | tr '[:upper:]' '[:lower:]')"
if [[ "${ACTUAL_SHA256}" != "${EXPECTED_SHA256}" ]]; then
  echo "[wardline-kernel] Fail-closed: SHA-256 mismatch!" >&2
  echo "  expected: ${EXPECTED_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  exit 1
fi
echo "[wardline-kernel] Verified SHA-256=${ACTUAL_SHA256}"

chmod 0644 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${OUT_PATH}"
trap - EXIT

echo "[wardline-kernel] Saved verified kernel to ${OUT_PATH} (${FILE_SIZE} bytes, sha256=${ACTUAL_SHA256})"
