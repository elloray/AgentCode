#!/usr/bin/env bash
# Install local Git replay hooks. A commit message carries a verified session
# reference, not a proof of the staged diff or of remote branch protection.
set -euo pipefail

REPO_DIR=.
SESSION=""
PROXY_BIN=""
KERNEL_BIN=""
STRICT=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO_DIR="$2"; shift 2 ;;
    --session) SESSION="$2"; shift 2 ;;
    --proxy) PROXY_BIN="$2"; shift 2 ;;
    --kernel) KERNEL_BIN="$2"; shift 2 ;;
    --strict) STRICT=1; shift ;;
    -h|--help)
      echo "Usage: install-git-hook.sh [--repo <DIR>] [--session <ID>] [--proxy <BIN>] [--kernel <BIN>] [--strict]"
      exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

cd "$REPO_DIR"
git rev-parse --show-toplevel >/dev/null
if git config --get core.hooksPath >/dev/null; then
  echo "A custom core.hooksPath is active. Integrate anchor-git with its existing manager." >&2
  exit 1
fi
HOOKS_DIR="$(git rev-parse --git-path hooks)"
[[ ! -L "$HOOKS_DIR" ]] || { echo "Refusing a redirected hooks directory" >&2; exit 1; }
mkdir -p "$HOOKS_DIR"
START_MARK="# >>> Agents.lean anchor-git hook >>>"
END_MARK="# <<< Agents.lean anchor-git hook <<<"
# Preflight both paths before touching either hook. Preserve unrelated hooks.
for name in prepare-commit-msg commit-msg; do
  file="$HOOKS_DIR/$name"
  if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) ]]; then
    echo "Refusing non-regular hook $file" >&2
    exit 1
  fi
  if [[ -s "$file" ]]; then
    if ! awk -v s="$START_MARK" -v e="$END_MARK" '
        NR==1 && $0=="#!/usr/bin/env bash" {next}
        NR==2 && $0=="set -euo pipefail" {next}
        $0==s && state==0 {state=1;next}
        $0==e && state==1 {state=2;next}
        state!=1 && NF {unexpected=1}
        END {exit (unexpected || state!=2)}
      ' "$file"; then
      echo "Preserving existing $file. Integrate anchor-git with the current hook." >&2
      exit 1
    fi
    if grep -q '^AG_INSTALLED_STRICT=1$' "$file"; then STRICT=1; fi
  fi
done

write_guard_hook() {
  local name="$1" tmp
  tmp="$(mktemp "$HOOKS_DIR/.agents-lean.XXXXXXXX")"
  {
    printf '#!/usr/bin/env bash\nset -euo pipefail\n%s\n' "$START_MARK"
    printf 'AG_PHASE=%q\nAG_INSTALLED_STRICT=%q\n' "$name" "$STRICT"
    printf 'AG_PROXY=%q\nAG_KERNEL=%q\nAG_SESSION=%q\n' "$PROXY_BIN" "$KERNEL_BIN" "$SESSION"
    cat <<'GUARD'
AG_MSG_FILE="$1"
AG_PROXY="${AG_PROXY:-${AGENT_GUARD_PROXY:-agent-guard-proxy}}"
AG_KERNEL="${AG_KERNEL:-${AGENT_GUARD_KERNEL:-}}"
AG_SESSION="${AG_SESSION:-${AGENT_GUARD_SESSION:-}}"
AG_ARGS=(anchor-git --workspace "$(git rev-parse --show-toplevel)" --require-sig --require-complete)
[[ -z "$AG_KERNEL" ]] || AG_ARGS+=(--kernel "$AG_KERNEL")
[[ -z "$AG_SESSION" ]] || AG_ARGS+=(--session "$AG_SESSION")
strict="$AG_INSTALLED_STRICT"
if [[ "${AGENT_GUARD_STRICT_GIT_HOOK:-0}" == 1 ]]; then strict=1; fi

# Validate existing trailers too. Check the final message after the editor in
# commit-msg. An invalid claim must not be left in an optional commit either.
if grep -Eiq '^[[:space:]]*(Agents-Lean-|LeanAgentGuard-)' "$AG_MSG_FILE"; then
  "$AG_PROXY" "${AG_ARGS[@]}" --verify-trailer "$(cat "$AG_MSG_FILE")" >/dev/null
elif [[ "$AG_PHASE" == prepare-commit-msg ]]; then
  if trailers="$("$AG_PROXY" "${AG_ARGS[@]}" 2>/dev/null)" && [[ -n "$trailers" ]]; then
    printf '\n\n%s\n' "$trailers" >> "$AG_MSG_FILE"
  elif [[ "$strict" == 1 ]]; then
    echo "[Agents.lean] A matching signed and complete session is required for this commit." >&2
    exit 1
  fi
elif [[ "$strict" == 1 ]]; then
  echo "[Agents.lean] The final message has no verified session reference." >&2
  exit 1
fi
GUARD
    printf '%s\n' "$END_MARK"
  } > "$tmp"
  chmod 755 "$tmp"
  mv -f "$tmp" "$HOOKS_DIR/$name"
  echo "Installed Agents.lean $name hook -> $HOOKS_DIR/$name"
}
write_guard_hook commit-msg
write_guard_hook prepare-commit-msg
