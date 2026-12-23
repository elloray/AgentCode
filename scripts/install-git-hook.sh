#!/usr/bin/env bash
# LeanAgentGuard Git Commit Proof Anchoring Hook Installer
#
# Installs an idempotent `prepare-commit-msg` hook into the target Git repository so that
# whenever a LeanAgentGuard protocol session log exists for the workspace, every commit
# automatically runs full offline Lean 4 replay (`agent-guard-proxy anchor-git`) and
# attaches cryptographic trailers:
#   LeanAgentGuard-Chain-Head: <SHA-256>
#   LeanAgentGuard-Policy-Hash: <SHA-256>
#   LeanAgentGuard-Verified-Checks: ...
#   LeanAgentGuard-Theorem: checkFast_eq_allowed
#
# Usage:
#   ./scripts/install-git-hook.sh [--repo <DIR>] [--session <ID>] [--proxy <BIN>] [--kernel <BIN>] [--strict]

set -euo pipefail

REPO_DIR="."
SESSION=""
PROXY_BIN=""
KERNEL_BIN=""
STRICT="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO_DIR="$2"; shift 2 ;;
    --session) SESSION="$2"; shift 2 ;;
    --proxy) PROXY_BIN="$2"; shift 2 ;;
    --kernel) KERNEL_BIN="$2"; shift 2 ;;
    --strict) STRICT="1"; shift ;;
    -h|--help)
      echo "Usage: install-git-hook.sh [--repo <DIR>] [--session <ID>] [--proxy <BIN>] [--kernel <BIN>] [--strict]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

REPO_ABS="$(cd "$REPO_DIR" && pwd)"
GIT_DIR="$(cd "$REPO_ABS" && git rev-parse --git-dir)"
case "$GIT_DIR" in
  /*) HOOKS_DIR="$GIT_DIR/hooks" ;;
  *)  HOOKS_DIR="$REPO_ABS/$GIT_DIR/hooks" ;;
esac
mkdir -p "$HOOKS_DIR"

HOOK_FILE="$HOOKS_DIR/prepare-commit-msg"
START_MARK="# >>> LeanAgentGuard anchor-git hook >>>"
END_MARK="# <<< LeanAgentGuard anchor-git hook <<<"

if [[ -f "$HOOK_FILE" ]] && grep -qF "$START_MARK" "$HOOK_FILE"; then
  # Strip existing managed block cleanly so re-install is idempotent
  TMP_HOOK="$(mktemp)"
  awk -v s="$START_MARK" -v e="$END_MARK" '
    $0 == s { skip = 1; next }
    $0 == e { skip = 0; next }
    !skip { print }
  ' "$HOOK_FILE" > "$TMP_HOOK"
  mv "$TMP_HOOK" "$HOOK_FILE"
elif [[ ! -f "$HOOK_FILE" ]]; then
  printf '#!/usr/bin/env bash\nset -euo pipefail\n' > "$HOOK_FILE"
fi

cat >> "$HOOK_FILE" <<EOF

$START_MARK
AG_MSG_FILE="\$1"
AG_PROXY="\${AGENT_GUARD_PROXY:-${PROXY_BIN:-agent-guard-proxy}}"
AG_KERNEL="\${AGENT_GUARD_KERNEL:-${KERNEL_BIN}}"
AG_SESSION="\${AGENT_GUARD_SESSION:-${SESSION}}"
AG_STRICT="\${AGENT_GUARD_STRICT_GIT_HOOK:-${STRICT}}"
AG_REPO="\$(git rev-parse --show-toplevel 2>/dev/null || pwd)"

if command -v "\$AG_PROXY" >/dev/null 2>&1 || [[ -x "\$AG_PROXY" ]]; then
  if ! grep -q '^LeanAgentGuard-Chain-Head:' "\$AG_MSG_FILE" 2>/dev/null; then
    AG_ARGS=(anchor-git --workspace "\$AG_REPO")
    [[ -n "\$AG_KERNEL" ]] && AG_ARGS+=(--kernel "\$AG_KERNEL")
    [[ -n "\$AG_SESSION" ]] && AG_ARGS+=(--session "\$AG_SESSION")
    if AG_TRAILERS="\$("\$AG_PROXY" "\${AG_ARGS[@]}" 2>/dev/null)"; then
      if [[ -n "\$AG_TRAILERS" ]]; then
        printf '\n%s\n' "\$AG_TRAILERS" >> "\$AG_MSG_FILE"
      fi
    elif [[ "\$AG_STRICT" == "1" ]]; then
      echo "[LeanAgentGuard] Strict commit anchoring failed (missing or tampered protocol log)." >&2
      exit 1
    fi
  fi
elif [[ "\$AG_STRICT" == "1" ]]; then
  echo "[LeanAgentGuard] Strict commit anchoring failed: '\$AG_PROXY' not found." >&2
  exit 1
fi
$END_MARK
EOF

chmod +x "$HOOK_FILE"
echo "Installed LeanAgentGuard prepare-commit-msg hook -> $HOOK_FILE"
