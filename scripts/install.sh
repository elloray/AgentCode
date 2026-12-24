#!/usr/bin/env bash
set -euo pipefail

# agents.lean One-Command Installer
#
# Usage:
#   # 1) Install from local built repo or prebuilt release archive:
#   ./scripts/install.sh
#   ./scripts/install.sh --from-archive dist/lean-agent-guard-v0.4.0-darwin-arm64.tar.gz
#
#   # 2) Install prebuilt binary directly from GitHub Releases:
#   curl -fsSL https://raw.githubusercontent.com/elloray/agents.lean/main/scripts/install.sh | sh
#   VERSION=v0.4.0 INSTALL_DIR=/usr/local/bin sh install.sh

REPO="${REPO:-elloray/agents.lean}"
VERSION="${VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
ARCHIVE_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-archive)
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
      echo "Usage: install.sh [--from-archive <TAR.GZ>] [--install-dir <DIR>] [--version <TAG>]"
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

install_pair() {
  local proxy_src="$1"
  local kernel_src="$2"
  cp "$proxy_src" "$INSTALL_DIR/agent-guard-proxy"
  cp "$kernel_src" "$INSTALL_DIR/agent-guard-kernel"
  chmod +x "$INSTALL_DIR/agent-guard-proxy" "$INSTALL_DIR/agent-guard-kernel"
  ln -sf "$INSTALL_DIR/agent-guard-proxy" "$INSTALL_DIR/agents-lean"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    codesign --force --sign - "$INSTALL_DIR/agent-guard-kernel" >/dev/null 2>&1 || true
  fi
}

if [[ -n "$ARCHIVE_PATH" ]]; then
  echo "[agents.lean] Installing from archive: $ARCHIVE_PATH"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  tar -xzf "$ARCHIVE_PATH" -C "$TMP_DIR"
  PROXY_BIN="$(find "$TMP_DIR" -name agent-guard-proxy -type f | head -n 1)"
  KERNEL_BIN="$(find "$TMP_DIR" -name agent-guard-kernel -type f | head -n 1)"
  if [[ -z "$PROXY_BIN" || -z "$KERNEL_BIN" ]]; then
    echo "error: archive missing agent-guard-proxy or agent-guard-kernel" >&2
    exit 1
  fi
  install_pair "$PROXY_BIN" "$KERNEL_BIN"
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
  tar -xzf "$TMP_DIR/release.tar.gz" -C "$TMP_DIR"
  PROXY_BIN="$(find "$TMP_DIR" -name agent-guard-proxy -type f | head -n 1)"
  KERNEL_BIN="$(find "$TMP_DIR" -name agent-guard-kernel -type f | head -n 1)"
  if [[ -z "$PROXY_BIN" || -z "$KERNEL_BIN" ]]; then
    echo "error: downloaded archive missing binaries" >&2
    exit 1
  fi
  install_pair "$PROXY_BIN" "$KERNEL_BIN"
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
echo "30-second Quick Start in any project:"
echo "  agents-lean draft --protocol \"浏览器必须新开页面并在结束前关闭；改代码先读后写、结束前跑测试\" --out AGENTS.md"
echo "  agents-lean setup-claude --write   # or: setup-codex / setup-cursor / setup-gemini --write"
echo "  agents-lean doctor"
