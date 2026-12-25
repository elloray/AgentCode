#!/usr/bin/env bash
set -euo pipefail

# Packages a self-contained Agents.lean release archive (~1.5 MB compressed) containing:
#   - bin/agent-guard-proxy  (1.8 MB Zero-Daemon Rust Guard Proxy, Multi-Agent Hooks, MCP & CLI)
#   - bin/agent-guard-kernel (2.7 MB Pure-Init Lean 4 Formally Verified Policy Kernel)
# plus docs, examples, and SHA-256 checksums for GitHub Releases distribution.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-local}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="arm64" ;;
esac

PKG_NAME="lean-agent-guard-${VERSION}-${OS}-${ARCH}"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$DIST_DIR/$PKG_NAME"
ARCHIVE="$DIST_DIR/${PKG_NAME}.tar.gz"

echo "=== Packaging $PKG_NAME ==="
"$ROOT_DIR/scripts/build.sh"

rm -rf "$STAGE_DIR" "$ARCHIVE"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/docs" "$STAGE_DIR/examples" "$STAGE_DIR/sdk/python" "$STAGE_DIR/sdk/typescript" "$STAGE_DIR/scripts"

cp "$ROOT_DIR/proxy/target/release/agent-guard-proxy" "$STAGE_DIR/bin/agent-guard-proxy"
cp "$ROOT_DIR/kernel/.lake/build/bin/agent-guard-kernel" "$STAGE_DIR/bin/agent-guard-kernel"
chmod +x "$STAGE_DIR/bin/agent-guard-proxy" "$STAGE_DIR/bin/agent-guard-kernel"
ln -sf agent-guard-proxy "$STAGE_DIR/bin/agents-lean"

if [[ "$OS" == "darwin" ]]; then
  codesign --force --sign - "$STAGE_DIR/bin/agent-guard-kernel"
fi

cp "$ROOT_DIR/README.md" "$ROOT_DIR/README.zh-CN.md" "$ROOT_DIR/LICENSE" "$STAGE_DIR/"
cp "$ROOT_DIR/docs/first-use.zh-CN.md" "$ROOT_DIR/docs/live-acceptance.zh-CN.md" "$ROOT_DIR/docs/l1-plan.zh-CN.md" "$ROOT_DIR/docs/l1-proof.zh-CN.md" "$ROOT_DIR/docs/acceptance.zh-CN.md" "$ROOT_DIR/docs/manual.md" "$ROOT_DIR/docs/manual.zh-CN.md" "$STAGE_DIR/docs/"
cp "$ROOT_DIR/examples/coding-repair.md" "$ROOT_DIR/examples/docs-review.md" "$ROOT_DIR/examples/handoff.md" "$ROOT_DIR/examples/dependency-review.md" "$STAGE_DIR/examples/"
cp "$ROOT_DIR/examples/records-hold.md" "$ROOT_DIR/examples/review-policy.md" "$ROOT_DIR/examples/AGENTS.protocol.md" "$ROOT_DIR/examples/AGENTS.protocol.zh-CN.md" "$ROOT_DIR/examples/trace.sample.json" "$STAGE_DIR/examples/"
cp "$ROOT_DIR/sdk/python/lean_agent_guard.py" "$ROOT_DIR/sdk/python/pyproject.toml" "$ROOT_DIR/sdk/python/README.md" "$STAGE_DIR/sdk/python/"
cp "$ROOT_DIR/sdk/typescript/lean_agent_guard.ts" "$ROOT_DIR/sdk/typescript/package.json" "$ROOT_DIR/sdk/typescript/tsconfig.json" "$ROOT_DIR/sdk/typescript/README.md" "$STAGE_DIR/sdk/typescript/"
mkdir -p "$STAGE_DIR/scripts/first_use"
cp "$ROOT_DIR/scripts/first_use/"contract-*.md "$ROOT_DIR/scripts/first_use/weekly.py" "$STAGE_DIR/scripts/first_use/"
cp "$ROOT_DIR/scripts/install.sh" "$ROOT_DIR/scripts/verify-proofs.sh" "$ROOT_DIR/scripts/install-git-hook.sh" "$STAGE_DIR/scripts/"

(cd "$DIST_DIR" && tar -czf "$ARCHIVE" "$PKG_NAME")
rm -rf "$STAGE_DIR"

if command -v shasum >/dev/null 2>&1; then
  (cd "$DIST_DIR" && shasum -a 256 "${PKG_NAME}.tar.gz" > "${PKG_NAME}.sha256")
elif command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST_DIR" && sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.sha256")
fi

echo ""
echo "Release artifact created:"
echo "  Archive  : $ARCHIVE"
echo "  Checksum : $DIST_DIR/${PKG_NAME}.sha256"
echo "  Install  : ./scripts/install.sh --from-archive $ARCHIVE"
