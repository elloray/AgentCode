#!/usr/bin/env bash
# Synthetic project only. This never approves a publication or changes a checkout.
set -euo pipefail
umask 077
if [[ $# != 3 && $# != 4 ]]; then
    echo "Usage: bash examples/l1-owner/demo.sh MODE INSTALLATION EXPECT_INSTALL [NEW_WITNESS_ON_OTHER_VOLUME]" >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
mode=$1
installation=$2
pin=$3
case "$mode" in
    vim|sublime) suite=clangd ;;
    vim-move) suite=move ;;
    codex|handoff) suite=python ;;
    *) echo "Use vim, vim-move, sublime, codex or handoff" >&2; exit 2 ;;
esac
base="$(mktemp -d /private/tmp/l1-owner.XXXXXXXX)"
printf 'Operator records in %s\n' "$base" >&2
domain=local
witness="$base/witness"
if [[ $# == 4 ]]; then
    domain=split-volume
    witness=$4
fi
source_dir="$base/input"
example=examples/l1-managed
cp -R "$example/source" "$source_dir"
cp AGENT-PROTOCOL.md "$source_dir/"
run_owner() {
    local cmd=$1
    shift
    python3 -I -S -B scripts/l1_workspace.py "owner-$cmd" \
        --installation "$installation" --expect-install "$pin" \
        --volume "$base/pages" --domain "$domain" --witness "$witness" "$@"
}
owner_head() {
    python3 -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["head"])' "$1"
}
run_owner init --source "$source_dir" --definition "$example/$suite.json" > "$base/init.json"
first="$(owner_head "$base/init.json")"
checkpoint=$first
run_isolated() {
    local name=$1
    shift
    run_owner "$name" --expect-head "$checkpoint" "$@" > "$base/$name.json"
    checkpoint="$(owner_head "$base/$name.json")"
}
case "$mode" in
    vim) run_isolated vim --script "$example/fix.vim" ;;
    vim-move) run_isolated vim --script "$example/move.vim" ;;
    codex)
        run_isolated codex --task 'Read src/add.py. Fix add to return a + b rather than subtract. Keep the two lines and the final newline. Run tests and stop to seal.'
        ;;
    handoff)
        run_isolated codex --task 'Read src/add.py' --max-calls 1
        run_isolated vim --script "$example/handoff.vim"
        ;;
    sublime) run_isolated sublime --open src/sample.c ;;
esac
run_owner recover --expect-head "$first" > "$base/recovery.json"
[[ "$(owner_head "$base/recovery.json")" == "$checkpoint" ]]
run_owner attest --expect-head "$checkpoint" > "$base/attest.json"
run_owner export --expect-head "$checkpoint" --dest "$base/export" > "$base/export.json"
python3 -I -S -B - "$base" "$mode" "$checkpoint" <<'PY'
import json
from pathlib import Path
import sys
base = Path(sys.argv[1])
def report(name):
    return json.loads((base / (name + ".json")).read_text())
r = report("attest")
if not (r["replayed"] and r["tested"] and r["stopped"] and r["head"] == sys.argv[3] == report("export")["head"]):
    raise ValueError("unconfirmed sealed export")
if sys.argv[2] == "handoff":
    events = report("vim")["client"]["events"]
    if [v["ok"] for v in events] != [False, True, True, True, True]:
        raise ValueError("missing handoff denial")
print(json.dumps({k: r[k] for k in ("head", "domain", "sequence", "revision", "spent", "tested", "stopped")}))
PY
printf 'Sealed snapshot in %s/export\n' "$base" >&2
