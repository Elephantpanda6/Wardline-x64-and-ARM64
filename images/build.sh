#!/usr/bin/env bash
set -euo pipefail

# Reproducible Linux ARM64 & x64 MicroVM golden guest image builder.
# Produces: verified Linux guest kernel (vmlinux), ext4 rootfs (rootfs.ext4) and cpio.gz
# initramfs (rootfs.cpio.gz) containing static /init (wardline-guest-init) and
# /usr/bin/wardline-guest-agent, and unsigned manifest.json ready for
# `wardline image sign` and `wardline image verify`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: images/build.sh [arch] [out_dir] [options]

Positional arguments (optional):
  arch                    Target architecture: x64|x86_64 or arm64|aarch64 (default: x64)
  out_dir                 Output directory (default: ./images/out-<canon_arch>)

Options:
  --arch <arch>           Set target architecture (x64|x86_64|arm64|aarch64)
  --out-dir <dir>         Set output directory
  --strict                Fail closed if real verified kernel or mke2fs is missing
                          (never writes kernel placeholders or tar fallbacks)
  --fetch-kernel          Fetch official Firecracker CI kernel via images/fetch-kernel.sh
  --target-bin <path>     Reuse an already-built wardline-guest-agent binary instead of cargo build
  --guest-init <path>     Path to static wardline-guest-init binary (overrides WARDLINE_GUEST_INIT)
  --initramfs             Require cpio.gz initramfs output (rootfs.cpio.gz alongside rootfs.ext4)
  -h, --help              Show this help message
EOF
}

ARCH=""
OUT_DIR=""
STRICT=0
FETCH_KERNEL=0
TARGET_BIN=""
GUEST_INIT_ARG=""
REQUIRE_INITRAMFS=0
POSITIONAL=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict)
      STRICT=1
      shift
      ;;
    --fetch-kernel)
      FETCH_KERNEL=1
      shift
      ;;
    --initramfs)
      REQUIRE_INITRAMFS=1
      shift
      ;;
    --target-bin)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "[wardline-image] --target-bin requires a file path argument" >&2
        exit 1
      fi
      TARGET_BIN="$2"
      shift 2
      ;;
    --guest-init)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "[wardline-image] --guest-init requires a file path argument" >&2
        exit 1
      fi
      GUEST_INIT_ARG="$2"
      shift 2
      ;;
    --arch)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "[wardline-image] --arch requires an architecture argument" >&2
        exit 1
      fi
      ARCH="$2"
      shift 2
      ;;
    --out-dir)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "[wardline-image] --out-dir requires a directory argument" >&2
        exit 1
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --*)
      echo "[wardline-image] Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

POS_IDX=0
if [[ -z "${ARCH}" ]]; then
  if [[ "${POS_IDX}" -lt "${#POSITIONAL[@]}" ]]; then
    ARCH="${POSITIONAL[${POS_IDX}]}"
    POS_IDX=$((POS_IDX + 1))
  else
    ARCH="x64"
  fi
fi

case "${ARCH}" in
  arm64|aarch64)
    RUST_TARGET="aarch64-unknown-linux-musl"
    CANON_ARCH="arm64"
    FC_ARCH="aarch64"
    ;;
  x64|x86_64|amd64)
    RUST_TARGET="x86_64-unknown-linux-musl"
    CANON_ARCH="x64"
    FC_ARCH="x86_64"
    ;;
  *)
    echo "[wardline-image] Unsupported arch: '${ARCH}' (expected arm64|aarch64 or x64|x86_64)" >&2
    exit 1
    ;;
esac

if [[ -z "${OUT_DIR}" ]]; then
  if [[ "${POS_IDX}" -lt "${#POSITIONAL[@]}" ]]; then
    OUT_DIR="${POSITIONAL[${POS_IDX}]}"
    POS_IDX=$((POS_IDX + 1))
  else
    OUT_DIR="${REPO_ROOT}/images/out-${CANON_ARCH}"
  fi
fi
if [[ "${POS_IDX}" -lt "${#POSITIONAL[@]}" ]]; then
  echo "[wardline-image] Unexpected extra positional argument: ${POSITIONAL[${POS_IDX}]}" >&2
  usage >&2
  exit 1
fi

# Strip trailing slashes (preserving root "/") so [[ -L ]] never dereferences a symlinked directory.
while [[ "${OUT_DIR}" != "/" && "${OUT_DIR}" == */ ]]; do
  OUT_DIR="${OUT_DIR%/}"
done
if [[ -L "${OUT_DIR}" ]]; then
  echo "[wardline-image] Fail-closed: output directory '${OUT_DIR}' is a symlink" >&2
  exit 1
fi
if [[ -e "${OUT_DIR}" && ! -d "${OUT_DIR}" ]]; then
  echo "[wardline-image] Fail-closed: output path '${OUT_DIR}' exists and is not a directory" >&2
  exit 1
fi
mkdir -p "${OUT_DIR}"

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print $1}'
  else
    echo "[wardline-image] Neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

verify_kernel_binary() {
  local kernel_path="$1"
  if [[ ! -f "${kernel_path}" ]]; then
    return 1
  fi
  local size
  size="$(wc -c < "${kernel_path}" | tr -d '[:space:]')"
  if [[ -z "${size}" || "${size}" -lt 64 ]]; then
    return 1
  fi
  if head -c 28 "${kernel_path}" 2>/dev/null | grep -q "WARDLINE_KERNEL_PLACEHOLDER"; then
    return 1
  fi
  local magic_hex
  magic_hex="$(od -An -tx1 -N4 "${kernel_path}" | tr -d ' \n\r\t')"
  if [[ "${magic_hex}" == "7f454c46" ]]; then
    return 0
  fi
  if [[ "${FC_ARCH}" == "aarch64" ]]; then
    local arm64_magic
    arm64_magic="$(od -An -tx1 -j56 -N4 "${kernel_path}" | tr -d ' \n\r\t')"
    if [[ "${arm64_magic}" == "41524d64" ]]; then
      return 0
    fi
  fi
  return 1
}

if [[ -n "${TARGET_BIN}" ]]; then
  if [[ ! -f "${TARGET_BIN}" ]]; then
    echo "[wardline-image] Fail-closed: --target-bin '${TARGET_BIN}' does not exist" >&2
    exit 1
  fi
  GUEST_AGENT_BIN="${TARGET_BIN}"
  echo "[wardline-image] Reusing prebuilt guest agent binary: ${GUEST_AGENT_BIN}"
else
  echo "[wardline-image] Building static guest agent for ${RUST_TARGET}..."
  (cd "${REPO_ROOT}" && cargo build --release --package wardline-guest-agent --target "${RUST_TARGET}")
  GUEST_AGENT_BIN="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/${RUST_TARGET}/release/wardline-guest-agent"
fi

GUEST_INIT_BIN=""
EXPLICIT_GUEST_INIT="${GUEST_INIT_ARG:-${WARDLINE_GUEST_INIT:-}}"
if [[ -n "${EXPLICIT_GUEST_INIT}" ]]; then
  if [[ ! -f "${EXPLICIT_GUEST_INIT}" ]]; then
    echo "[wardline-image] Fail-closed: WARDLINE_GUEST_INIT/--guest-init '${EXPLICIT_GUEST_INIT}' does not exist" >&2
    exit 1
  fi
  GUEST_INIT_BIN="${EXPLICIT_GUEST_INIT}"
  echo "[wardline-image] Using explicit wardline-guest-init binary: ${GUEST_INIT_BIN}"
else
  PREBUILT_GUEST_INIT="${REPO_ROOT}/zig-out/linux-${CANON_ARCH}/wardline-guest-init"
  if [[ -f "${PREBUILT_GUEST_INIT}" ]]; then
    GUEST_INIT_BIN="${PREBUILT_GUEST_INIT}"
    echo "[wardline-image] Using prebuilt wardline-guest-init binary: ${GUEST_INIT_BIN}"
  elif command -v zig >/dev/null 2>&1; then
    echo "[wardline-image] Building static wardline-guest-init via 'zig build guest-init -j1'..."
    if (cd "${REPO_ROOT}" && zig build guest-init -j1) && [[ -f "${PREBUILT_GUEST_INIT}" ]]; then
      GUEST_INIT_BIN="${PREBUILT_GUEST_INIT}"
    fi
  fi
fi

STAGE_DIR="$(mktemp -d)"
ROOTFS_WORK_DIR=""
ROOTFS_TMP=""
INITRAMFS_TMP=""
KERNEL_TMP=""
MANIFEST_TMP=""
cleanup() {
  [[ -n "${MANIFEST_TMP}" ]] && rm -f "${MANIFEST_TMP}"
  [[ -n "${KERNEL_TMP}" ]] && rm -f "${KERNEL_TMP}"
  [[ -n "${INITRAMFS_TMP}" ]] && rm -f "${INITRAMFS_TMP}"
  [[ -n "${ROOTFS_TMP}" ]] && rm -f "${ROOTFS_TMP}"
  [[ -n "${ROOTFS_WORK_DIR}" ]] && rm -rf "${ROOTFS_WORK_DIR}"
  [[ -n "${STAGE_DIR}" ]] && rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

mkdir -p \
  "${STAGE_DIR}/workspace" \
  "${STAGE_DIR}/bin" \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/dev" \
  "${STAGE_DIR}/proc" \
  "${STAGE_DIR}/sys" \
  "${STAGE_DIR}/tmp" \
  "${STAGE_DIR}/etc"
chmod 0755 \
  "${STAGE_DIR}" \
  "${STAGE_DIR}/workspace" \
  "${STAGE_DIR}/bin" \
  "${STAGE_DIR}/usr" \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/dev" \
  "${STAGE_DIR}/proc" \
  "${STAGE_DIR}/sys" \
  "${STAGE_DIR}/etc"
chmod 1777 "${STAGE_DIR}/tmp"

if [[ -n "${GUEST_INIT_BIN}" ]]; then
  echo "[wardline-image] Installing wardline-guest-init as /init and wardline-guest-agent as /usr/bin/wardline-guest-agent"
  cp "${GUEST_INIT_BIN}" "${STAGE_DIR}/init"
  chmod 0755 "${STAGE_DIR}/init"
  cp "${GUEST_AGENT_BIN}" "${STAGE_DIR}/usr/bin/wardline-guest-agent"
  chmod 0755 "${STAGE_DIR}/usr/bin/wardline-guest-agent"
else
  echo "[wardline-image] Warning: wardline-guest-init not found (build with 'zig build guest-init' or set WARDLINE_GUEST_INIT=<path>); falling back to wardline-guest-agent as /init (no PID 1 mount/vsock supervisor)" >&2
  cp "${GUEST_AGENT_BIN}" "${STAGE_DIR}/init"
  chmod 0755 "${STAGE_DIR}/init"
  cp "${GUEST_AGENT_BIN}" "${STAGE_DIR}/usr/bin/wardline-guest-agent"
  chmod 0755 "${STAGE_DIR}/usr/bin/wardline-guest-agent"
fi

ROOTFS_IMG="${OUT_DIR}/rootfs.ext4"
INITRAMFS_IMG="${OUT_DIR}/rootfs.cpio.gz"
KERNEL_IMG="${OUT_DIR}/vmlinux"
MANIFEST_PATH="${OUT_DIR}/manifest.json"

if [[ -d "${ROOTFS_IMG}" || -d "${INITRAMFS_IMG}" || -d "${KERNEL_IMG}" || -d "${MANIFEST_PATH}" ]]; then
  echo "[wardline-image] Fail-closed: output artifact path in '${OUT_DIR}' is an existing directory" >&2
  exit 1
fi

MKE2FS_BIN=""
if command -v mke2fs >/dev/null 2>&1; then
  MKE2FS_BIN="$(command -v mke2fs)"
elif [[ -x "/sbin/mke2fs" ]]; then
  MKE2FS_BIN="/sbin/mke2fs"
elif [[ -x "/usr/sbin/mke2fs" ]]; then
  MKE2FS_BIN="/usr/sbin/mke2fs"
fi

if [[ -n "${MKE2FS_BIN}" ]]; then
  ROOTFS_WORK_DIR="$(mktemp -d "${OUT_DIR}/.rootfs.work.XXXXXX")"
  "${MKE2FS_BIN}" -t ext4 -d "${STAGE_DIR}" -r 1 -N 0 -m 5 -L wardline-guest "${ROOTFS_WORK_DIR}/rootfs.ext4" 32M
  chmod 0644 "${ROOTFS_WORK_DIR}/rootfs.ext4"
  mv -f "${ROOTFS_WORK_DIR}/rootfs.ext4" "${ROOTFS_IMG}"
  rmdir "${ROOTFS_WORK_DIR}"
  ROOTFS_WORK_DIR=""
elif [[ "${STRICT}" -eq 1 ]]; then
  echo "[wardline-image] Fail-closed (--strict): mke2fs (e2fsprogs) is required to build ext4 rootfs" >&2
  exit 1
else
  echo "[wardline-image] Warning: mke2fs not found; falling back to tar archive at ${ROOTFS_IMG}" >&2
  ROOTFS_TMP="$(mktemp "${OUT_DIR}/.rootfs.ext4.tmp.XXXXXX")"
  tar -cf "${ROOTFS_TMP}" -C "${STAGE_DIR}" .
  chmod 0644 "${ROOTFS_TMP}"
  mv -f "${ROOTFS_TMP}" "${ROOTFS_IMG}"
  ROOTFS_TMP=""
fi

INITRAMFS_SHA=""
if command -v cpio >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1; then
  INITRAMFS_TMP="$(mktemp "${OUT_DIR}/.rootfs.cpio.gz.tmp.XXXXXX")"
  (
    cd "${STAGE_DIR}"
    find . -mindepth 1 | LC_ALL=C sort | sed 's|^\./||' | cpio -o -H newc 2>/dev/null | gzip -n -9
  ) > "${INITRAMFS_TMP}"
  chmod 0644 "${INITRAMFS_TMP}"
  mv -f "${INITRAMFS_TMP}" "${INITRAMFS_IMG}"
  INITRAMFS_TMP=""
  INITRAMFS_SHA="$(compute_sha256 "${INITRAMFS_IMG}")"
elif [[ "${REQUIRE_INITRAMFS}" -eq 1 ]]; then
  echo "[wardline-image] Fail-closed (--initramfs): cpio and gzip are required to build rootfs.cpio.gz" >&2
  exit 1
else
  echo "[wardline-image] Note: cpio or gzip not found; skipping rootfs.cpio.gz initramfs generation" >&2
fi

if [[ -n "${WARDLINE_KERNEL_PATH:-}" ]]; then
  if [[ ! -f "${WARDLINE_KERNEL_PATH}" ]]; then
    echo "[wardline-image] Fail-closed: WARDLINE_KERNEL_PATH='${WARDLINE_KERNEL_PATH}' does not exist" >&2
    exit 1
  fi
  KERNEL_TMP="$(mktemp "${OUT_DIR}/.vmlinux.tmp.XXXXXX")"
  cp "${WARDLINE_KERNEL_PATH}" "${KERNEL_TMP}"
  chmod 0644 "${KERNEL_TMP}"
  mv -f "${KERNEL_TMP}" "${KERNEL_IMG}"
  KERNEL_TMP=""
elif [[ "${FETCH_KERNEL}" -eq 1 ]]; then
  bash "${SCRIPT_DIR}/fetch-kernel.sh" "${FC_ARCH}" "${KERNEL_IMG}"
elif [[ -L "${KERNEL_IMG}" ]]; then
  echo "[wardline-image] Fail-closed: existing kernel path '${KERNEL_IMG}' is a symlink" >&2
  exit 1
fi

if [[ "${STRICT}" -eq 1 ]]; then
  if ! verify_kernel_binary "${KERNEL_IMG}"; then
    echo "[wardline-image] Fail-closed (--strict): real verified Linux kernel missing or invalid at ${KERNEL_IMG}" >&2
    echo "[wardline-image] Pass --fetch-kernel or set WARDLINE_KERNEL_PATH=<path-to-vmlinux>." >&2
    exit 1
  fi
elif [[ ! -f "${KERNEL_IMG}" ]]; then
  echo "[wardline-image] Note: place guest kernel at ${KERNEL_IMG} (or pass --fetch-kernel / set WARDLINE_KERNEL_PATH) before signing." >&2
  KERNEL_TMP="$(mktemp "${OUT_DIR}/.vmlinux.tmp.XXXXXX")"
  printf "WARDLINE_KERNEL_PLACEHOLDER_%s\n" "${CANON_ARCH}" > "${KERNEL_TMP}"
  chmod 0644 "${KERNEL_TMP}"
  mv -f "${KERNEL_TMP}" "${KERNEL_IMG}"
  KERNEL_TMP=""
fi

KERNEL_SHA="$(compute_sha256 "${KERNEL_IMG}")"
ROOTFS_SHA="$(compute_sha256 "${ROOTFS_IMG}")"
EPOCH="$(date -u +%s)"

MANIFEST_TMP="$(mktemp "${OUT_DIR}/.manifest.json.tmp.XXXXXX")"
cat > "${MANIFEST_TMP}" <<EOF
{
  "format_version": 2,
  "arch": "${CANON_ARCH}",
  "kernel_file": "vmlinux",
  "kernel_sha256": "${KERNEL_SHA}",
  "rootfs_file": "rootfs.ext4",
  "rootfs_sha256": "${ROOTFS_SHA}",
  "snapshot_file": null,
  "snapshot_sha256": null,
  "build_epoch": ${EPOCH}
}
EOF
chmod 0644 "${MANIFEST_TMP}"
mv -f "${MANIFEST_TMP}" "${MANIFEST_PATH}"
MANIFEST_TMP=""

echo "[wardline-image] Built ${OUT_DIR}/manifest.json (arch=${CANON_ARCH})"
echo "[wardline-image]   vmlinux:        ${KERNEL_SHA}"
echo "[wardline-image]   rootfs.ext4:    ${ROOTFS_SHA}"
if [[ -n "${INITRAMFS_SHA}" ]]; then
  echo "[wardline-image]   rootfs.cpio.gz: ${INITRAMFS_SHA}"
fi
echo "[wardline-image] Sign golden image:"
echo "  wardline image sign --dir ${OUT_DIR} --arch ${CANON_ARCH} --kernel vmlinux --rootfs rootfs.ext4 --seed-file <PATH_TO_32B_ED25519_SEED>"
echo "[wardline-image] Verify golden image:"
echo "  wardline image verify --dir ${OUT_DIR} --pubkey <64_HEX_ED25519_PUBKEY>"
