#!/usr/bin/env bash
set -euo pipefail

# agents.lean One-Command Installer
#
# Usage:
#   # 1) Install from local built repo or prebuilt release archive:
#   ./scripts/install.sh
#   ./scripts/install.sh --from-archive dist/lean-agent-guard-local-darwin-arm64.tar.gz
#
#   # 2) Install prebuilt binary directly from GitHub Releases:
#   curl -fsSL https://raw.githubusercontent.com/elloray/agents.lean/main/scripts/install.sh | bash
#   VERSION=latest INSTALL_DIR=/usr/local/bin bash install.sh

REPO="${REPO:-elloray/agents.lean}"
VERSION="${VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
ARCHIVE_PATH=""
EXPECTED_SHA256=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sha256)
      EXPECTED_SHA256="${2:-}"
      [[ "$EXPECTED_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "Invalid SHA-256" >&2; exit 2; }
      shift 2
      ;;
    --from-archive)
      [[ $# -ge 2 && -f "$2" ]] || { echo "Missing release archive" >&2; exit 2; }
      ARCHIVE_PATH="${2:-}"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install.sh [--from-archive <TAR.GZ>] [--sha256 <HEX>] [--install-dir <DIR>] [--version <TAG>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$INSTALL_DIR"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || pwd)"

verify_release() {
  local archive="$1"
  local checksums="$2"
  local recorded=""
  local actual
  if [[ -f "$checksums" ]]; then
    recorded="$(awk 'NR == 1 {print $1} END { if (NR != 1) exit 1 }' "$checksums")" || {
      echo "error: expected one release checksum" >&2
      return 1
    }
    if [[ ! "$recorded" =~ ^[0-9a-f]{64}$ ]]; then
      echo "error: invalid release checksum" >&2
      return 1
    fi
  fi
  if [[ -z "$recorded" && -z "$EXPECTED_SHA256" ]]; then
    echo "[agents.lean] Missing checksum. Supply a matching .sha256 file or an independent --sha256 value." >&2
    return 1
  fi
  if command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 < "$archive" | awk '{print $1}')"
  else
    actual="$(sha256sum < "$archive" | awk '{print $1}')"
  fi
  if [[ ( -n "$recorded" && "$actual" != "$recorded" ) || ( -n "$EXPECTED_SHA256" && "$actual" != "$EXPECTED_SHA256" ) ]]; then
    echo "error: release SHA-256 mismatch" >&2
    return 1
  fi
  echo "[agents.lean] Verified release SHA-256 $actual"
}

install_release() {
  local archive="$1"
  local checksum="$2"
  local name member
  verify_release "$archive" "$checksum"
  tar -tzf "$archive" > "$TMP_DIR/list"
  for name in agent-guard-proxy agent-guard-kernel; do
    member="$(awk -F/ -v n="$name" '$NF==n {print; count++} END {if (count!=1) exit 1}' "$TMP_DIR/list")" || {
      echo "error: release must contain one $name" >&2
      return 1
    }
    if [[ ! "$member" =~ ^[a-zA-Z0-9_./-]+$ || "$member" == -* ]]; then
      echo "error: invalid member name" >&2
      return 1
    fi
    # Extract the selected payloads to private, fixed file names.
    tar -xOzf "$archive" "$member" > "$TMP_DIR/$name"
    [[ -s "$TMP_DIR/$name" ]] || return 1
  done
  install_pair "$TMP_DIR/agent-guard-proxy" "$TMP_DIR/agent-guard-kernel"
}

install_pair() {
  local proxy_src="$1"
  local kernel_src="$2"
  if [[ -L "$INSTALL_DIR/agent-guard-proxy" || -L "$INSTALL_DIR/agent-guard-kernel" ]]; then
    echo "error: refusing to overwrite linked binaries" >&2
    return 1
  fi
  cp "$proxy_src" "$INSTALL_DIR/agent-guard-proxy"
  cp "$kernel_src" "$INSTALL_DIR/agent-guard-kernel"
  chmod +x "$INSTALL_DIR/agent-guard-proxy" "$INSTALL_DIR/agent-guard-kernel"
  ln -sf "$INSTALL_DIR/agent-guard-proxy" "$INSTALL_DIR/agents-lean"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    codesign --force --sign - "$INSTALL_DIR/agent-guard-kernel" >/dev/null
    codesign --verify "$INSTALL_DIR/agent-guard-kernel"
  fi
}

if [[ -n "$ARCHIVE_PATH" ]]; then
  echo "[agents.lean] Installing from archive: $ARCHIVE_PATH"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  install_release "$ARCHIVE_PATH" "${ARCHIVE_PATH%.tar.gz}.sha256"
elif [[ -f "$REPO_ROOT/proxy/target/release/agent-guard-proxy" && -f "$REPO_ROOT/kernel/.lake/build/bin/agent-guard-kernel" ]]; then
  echo "[agents.lean] Installing locally built binaries from $REPO_ROOT"
  install_pair \
    "$REPO_ROOT/proxy/target/release/agent-guard-proxy" \
    "$REPO_ROOT/kernel/.lake/build/bin/agent-guard-kernel"
else
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) ARCH="x86_64" ;;
    arm64|aarch64) ARCH="arm64" ;;
  esac

  if [[ "$VERSION" == "latest" ]]; then
    URL="https://github.com/${REPO}/releases/latest/download/lean-agent-guard-${OS}-${ARCH}.tar.gz"
  else
    URL="https://github.com/${REPO}/releases/download/${VERSION}/lean-agent-guard-${VERSION}-${OS}-${ARCH}.tar.gz"
  fi

  echo "[agents.lean] Downloading prebuilt release from $URL ..."
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  curl -fsSL "$URL" -o "$TMP_DIR/release.tar.gz"
  if [[ -z "$EXPECTED_SHA256" ]]; then
    curl -fsSL "${URL%.tar.gz}.sha256" -o "$TMP_DIR/release.sha256"
  fi
  install_release "$TMP_DIR/release.tar.gz" "$TMP_DIR/release.sha256"
fi

echo ""
echo "Installed agents.lean into $INSTALL_DIR:"
echo "  - $INSTALL_DIR/agents-lean (CLI alias -> agent-guard-proxy)"
echo "  - $INSTALL_DIR/agent-guard-proxy"
echo "  - $INSTALL_DIR/agent-guard-kernel"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add this to your shell profile (~/.zshrc or ~/.bashrc):"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

echo ""
echo "After reviewing the project rules, choose one setup per project"
echo "  agents-lean setup --codex --trust-guard-hooks --write"
echo "  agents-lean setup --mcp-only --service FILE --write"
echo "Run a task from that project"
echo "  agents-lean task 'GOAL'"
echo "See docs/first-use.zh-CN.md for trust scope and service examples."
