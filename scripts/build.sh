#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.elan/bin:$PATH"

echo "[1/3] Building and formally verifying Lean 4 kernel..."
(cd "$ROOT_DIR/kernel" && lake build)

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "[2/3] Re-signing Lean 4 native binary for macOS ARM64..."
  codesign --force --sign - "$ROOT_DIR/kernel/.lake/build/bin/agent-guard-kernel"
else
  echo "[2/3] Skipping macOS codesign..."
fi

echo "[3/3] Testing and building Rust MCP proxy..."
(cd "$ROOT_DIR/proxy" && cargo test && cargo build --release)

echo "Done! Try running:"
echo "  $ROOT_DIR/proxy/target/release/agent-guard-proxy demo \\"
echo "    --workspace $ROOT_DIR \\"
echo "    --kernel $ROOT_DIR/kernel/.lake/build/bin/agent-guard-kernel"
