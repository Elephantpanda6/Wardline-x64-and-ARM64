#!/usr/bin/env bash
set -euo pipefail

# Wardline fail-closed release installer for Linux & macOS (x86_64 & aarch64).
# Downloads the matching release archive and SHA256SUMS from GitHub Releases,
# verifies SHA-256 integrity fail-closed, and installs all 5 Wardline binaries.

REPO_SLUG="Elephantpanda6/Wardline-x64-and-ARM64"
VERSION="latest"
INSTALL_DIR="${WARDLINE_INSTALL_DIR:-${HOME}/.local/bin}"
DRY_RUN=0

BINARIES=(
  "wardline"
  "wardline-guard"
  "wardline-mcp"
  "wardline-verify"
  "wardline-guest-agent"
)

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version <tag>       Release tag to install (e.g. v1.0.0; default: latest)
  --install-dir <dir>   Target binary directory (default: ${WARDLINE_INSTALL_DIR:-$HOME/.local/bin})
  --dry-run             Print detected platform, URLs, and target paths without downloading
  -h, --help            Show this help message

Environment:
  WARDLINE_INSTALL_DIR       Override default install directory
  WARDLINE_RELEASE_BASE_URL  Optional mirror/base URL override for release assets
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "[wardline-install] --version requires a release tag argument" >&2
        exit 1
      fi
      VERSION="$2"
      shift 2
      ;;
    --install-dir)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "[wardline-install] --install-dir requires a directory argument" >&2
        exit 1
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[wardline-install] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

detect_os() {
  local raw_os
  raw_os="$(uname -s)"
  case "${raw_os}" in
    Linux)
      printf '%s' "linux"
      ;;
    Darwin)
      printf '%s' "macos"
      ;;
    *)
      echo "[wardline-install] Unsupported OS: '${raw_os}' (expected Linux or Darwin)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  local raw_arch
  raw_arch="$(uname -m)"
  case "${raw_arch}" in
    x86_64|amd64)
      printf '%s' "x64"
      ;;
    aarch64|arm64)
      printf '%s' "arm64"
      ;;
    *)
      echo "[wardline-install] Unsupported architecture: '${raw_arch}' (expected x86_64 or aarch64/arm64)" >&2
      exit 1
      ;;
  esac
}

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print tolower($1)}'
  else
    echo "[wardline-install] Fail-closed: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

download_file() {
  local url="$1"
  local dest="$2"
  if [[ "${url}" != https://* ]]; then
    echo "[wardline-install] Fail-closed: download URL must use https:// (got '${url}')" >&2
    exit 1
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 "${url}" -o "${dest}"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --secure-protocol=TLSv1_2 -O "${dest}" "${url}"
  else
    echo "[wardline-install] Fail-closed: neither curl nor wget is installed" >&2
    exit 1
  fi
}

VERSION_RE='^(latest|v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?)$'
if [[ ! "${VERSION}" =~ ${VERSION_RE} || "${VERSION}" == *".."* ]]; then
  echo "[wardline-install] Fail-closed: invalid --version '${VERSION}' (expected 'latest' or semver tag like 'v1.0.0')" >&2
  exit 1
fi

OS_TAG="$(detect_os)"
ARCH_TAG="$(detect_arch)"
ARCHIVE_NAME="wardline-${OS_TAG}-${ARCH_TAG}.tar.gz"

if [[ -n "${WARDLINE_RELEASE_BASE_URL:-}" ]]; then
  if [[ "${WARDLINE_RELEASE_BASE_URL}" != https://* ]]; then
    echo "[wardline-install] Fail-closed: WARDLINE_RELEASE_BASE_URL must use https:// (got '${WARDLINE_RELEASE_BASE_URL}')" >&2
    exit 1
  fi
  BASE_URL="${WARDLINE_RELEASE_BASE_URL%/}"
elif [[ "${VERSION}" == "latest" ]]; then
  BASE_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
fi

ARCHIVE_URL="${BASE_URL}/${ARCHIVE_NAME}"
CHECKSUMS_URL="${BASE_URL}/SHA256SUMS"

# Normalize trailing slashes (preserving root "/") so symlink checks never dereference a directory symlink.
while [[ "${INSTALL_DIR}" != "/" && "${INSTALL_DIR}" == */ ]]; do
  INSTALL_DIR="${INSTALL_DIR%/}"
done

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[wardline-install] Dry run:"
  echo "  os:           ${OS_TAG}"
  echo "  arch:         ${ARCH_TAG}"
  echo "  version:      ${VERSION}"
  echo "  archive_url:  ${ARCHIVE_URL}"
  echo "  checksum_url: ${CHECKSUMS_URL}"
  echo "  install_dir:  ${INSTALL_DIR}"
  echo "  binaries:     ${BINARIES[*]}"
  exit 0
fi

if [[ -L "${INSTALL_DIR}" ]]; then
  echo "[wardline-install] Fail-closed: install directory '${INSTALL_DIR}' is a symlink" >&2
  exit 1
fi
if [[ -e "${INSTALL_DIR}" && ! -d "${INSTALL_DIR}" ]]; then
  echo "[wardline-install] Fail-closed: install path '${INSTALL_DIR}' exists and is not a directory" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
STAGED_TMP=""
cleanup() {
  if [[ -n "${STAGED_TMP}" ]]; then
    rm -f "${STAGED_TMP}"
  fi
  if [[ -n "${TMP_DIR:-}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
CHECKSUMS_PATH="${TMP_DIR}/SHA256SUMS"

echo "[wardline-install] Downloading ${ARCHIVE_NAME} (${VERSION})..."
download_file "${ARCHIVE_URL}" "${ARCHIVE_PATH}"
download_file "${CHECKSUMS_URL}" "${CHECKSUMS_PATH}"

EXPECTED_SHA=""
while IFS= read -r line || [[ -n "${line}" ]]; do
  line="${line%$'\r'}"
  [[ -z "${line}" ]] && continue
  # Parse standard "<64-hex>  <filename>" or "<64-hex> *<filename>" lines.
  hash_part="${line%%[[:space:]]*}"
  file_part="${line#*[[:space:]]}"
  file_part="${file_part#"${file_part%%[![:space:]]*}"}"
  file_part="${file_part#\*}"
  if [[ "${file_part}" == "${ARCHIVE_NAME}" || "${file_part}" == "./${ARCHIVE_NAME}" ]]; then
    EXPECTED_SHA="$(printf '%s' "${hash_part}" | tr '[:upper:]' '[:lower:]')"
    break
  fi
done < "${CHECKSUMS_PATH}"

if [[ ! "${EXPECTED_SHA}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "[wardline-install] Fail-closed: no valid SHA-256 entry found for '${ARCHIVE_NAME}' in SHA256SUMS" >&2
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "${ARCHIVE_PATH}")"
if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
  echo "[wardline-install] Fail-closed: SHA-256 checksum mismatch for ${ARCHIVE_NAME}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "[wardline-install] Verified SHA-256: ${ACTUAL_SHA}"

# Pre-inspect archive entries before extraction: reject symlinks, hardlinks, devices, FIFOs,
# path traversal, absolute/option-like paths, duplicates, and any non-allowlisted entries.
TAR_VERBOSE_OUT="$(tar -tvzf "${ARCHIVE_PATH}")"
TAR_NAMES_OUT="$(tar -tzf "${ARCHIVE_PATH}")"
if [[ -z "${TAR_VERBOSE_OUT}" || -z "${TAR_NAMES_OUT}" ]]; then
  echo "[wardline-install] Fail-closed: archive '${ARCHIVE_NAME}' is empty" >&2
  exit 1
fi

VERBOSE_LINES=()
while IFS= read -r line; do
  line="${line%$'\r'}"
  VERBOSE_LINES+=("${line}")
done <<< "${TAR_VERBOSE_OUT}"

NAME_LINES=()
while IFS= read -r line; do
  line="${line%$'\r'}"
  NAME_LINES+=("${line}")
done <<< "${TAR_NAMES_OUT}"

if [[ "${#VERBOSE_LINES[@]}" -eq 0 || "${#VERBOSE_LINES[@]}" -ne "${#NAME_LINES[@]}" ]]; then
  echo "[wardline-install] Fail-closed: inconsistent tar archive listing for '${ARCHIVE_NAME}'" >&2
  exit 1
fi

MODE_RE='^([-d])[rwxstST-]{9}[@+.]?[[:space:]]'
SEEN_NAMES=()
EXTRACT_MEMBERS=()

is_seen_name() {
  local needle="$1"
  local existing
  if [[ "${#SEEN_NAMES[@]}" -eq 0 ]]; then
    return 1
  fi
  for existing in "${SEEN_NAMES[@]}"; do
    if [[ "${existing}" == "${needle}" ]]; then
      return 0
    fi
  done
  return 1
}

for ((i = 0; i < ${#NAME_LINES[@]}; i++)); do
  vline="${VERBOSE_LINES[${i}]}"
  entry="${NAME_LINES[${i}]}"

  if [[ ! "${vline}" =~ ${MODE_RE} ]]; then
    echo "[wardline-install] Fail-closed: rejected non-regular/unsafe archive entry '${vline}'" >&2
    exit 1
  fi
  ftype="${BASH_REMATCH[1]}"

  if [[ -z "${entry}" || "${entry}" == /* || "${entry}" == -* || "${entry}" == *".."* ]]; then
    echo "[wardline-install] Fail-closed: rejected unsafe archive path '${entry}'" >&2
    exit 1
  fi

  if [[ "${ftype}" == "d" ]]; then
    if [[ "${entry}" != "." && "${entry}" != "./" ]]; then
      echo "[wardline-install] Fail-closed: unexpected directory entry '${entry}' in archive" >&2
      exit 1
    fi
    continue
  fi

  if [[ "${vline}" != *" ${entry}" && "${vline}" != *$'\t'"${entry}" ]]; then
    echo "[wardline-install] Fail-closed: archive listing mismatch for entry '${entry}'" >&2
    exit 1
  fi

  norm_name="${entry#./}"
  if [[ "${norm_name}" == */* ]]; then
    echo "[wardline-install] Fail-closed: nested archive entry '${entry}' rejected" >&2
    exit 1
  fi

  case "${norm_name}" in
    wardline|wardline-guard|wardline-mcp|wardline-verify|wardline-guest-agent)
      if is_seen_name "${norm_name}"; then
        echo "[wardline-install] Fail-closed: duplicate archive entry '${norm_name}'" >&2
        exit 1
      fi
      SEEN_NAMES+=("${norm_name}")
      EXTRACT_MEMBERS+=("${entry}")
      ;;
    SHA256SUMS)
      if is_seen_name "${norm_name}"; then
        echo "[wardline-install] Fail-closed: duplicate archive entry '${norm_name}'" >&2
        exit 1
      fi
      SEEN_NAMES+=("${norm_name}")
      ;;
    *)
      echo "[wardline-install] Fail-closed: unexpected archive entry '${entry}' not in allowlist" >&2
      exit 1
      ;;
  esac
done

if [[ "${#EXTRACT_MEMBERS[@]}" -ne "${#BINARIES[@]}" ]]; then
  echo "[wardline-install] Fail-closed: archive missing required Wardline binaries (found ${#EXTRACT_MEMBERS[@]}/${#BINARIES[@]})" >&2
  exit 1
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}"
tar -xzf "${ARCHIVE_PATH}" -C "${EXTRACT_DIR}" "${EXTRACT_MEMBERS[@]}"

if [[ -L "${INSTALL_DIR}" ]]; then
  echo "[wardline-install] Fail-closed: install directory '${INSTALL_DIR}' is a symlink" >&2
  exit 1
fi
mkdir -p "${INSTALL_DIR}"
for bin_name in "${BINARIES[@]}"; do
  src_path="${EXTRACT_DIR}/${bin_name}"
  if [[ ! -f "${src_path}" || -L "${src_path}" ]]; then
    echo "[wardline-install] Fail-closed: expected regular binary '${bin_name}' missing from archive" >&2
    exit 1
  fi
  dest_path="${INSTALL_DIR}/${bin_name}"
  if [[ -L "${dest_path}" || -d "${dest_path}" ]]; then
    echo "[wardline-install] Fail-closed: destination '${dest_path}' is a symlink or directory" >&2
    exit 1
  fi
  tmp_dest="$(mktemp "${INSTALL_DIR}/.${bin_name}.install.XXXXXX")"
  STAGED_TMP="${tmp_dest}"
  cp "${src_path}" "${tmp_dest}"
  chmod 0755 "${tmp_dest}"
  mv -f "${tmp_dest}" "${dest_path}"
  STAGED_TMP=""
done

echo "[wardline-install] Installed 5 Wardline binaries into ${INSTALL_DIR}:"
for bin_name in "${BINARIES[@]}"; do
  echo "  - ${INSTALL_DIR}/${bin_name}"
done

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo "[wardline-install] Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

echo "[wardline-install] Verify installation with:"
echo "  \"${INSTALL_DIR}/wardline\" doctor --json"
