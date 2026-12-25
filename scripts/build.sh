#!/usr/bin/env bash
set -euo pipefail

# Build both the Lean 4 universal protocol kernel and the Rust runtime proxy.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.elan/bin:$PATH"

echo "[1/2] Building Lean 4 universal protocol kernel..."
(cd "$ROOT_DIR/kernel" && lake build)

echo "[2/2] Building Rust proxy (agents-lean / agent-guard-proxy)..."
(cd "$ROOT_DIR/proxy" && cargo build --locked --release)
ln -sf agent-guard-proxy "$ROOT_DIR/proxy/target/release/agents-lean"

echo ""
echo "Build complete!"
echo "  Kernel: $ROOT_DIR/kernel/.lake/build/bin/agent-guard-kernel"
echo "  CLI   : $ROOT_DIR/proxy/target/release/agents-lean"
echo ""
echo "Quick start:"
echo "  $ROOT_DIR/proxy/target/release/agents-lean setup --codex"
