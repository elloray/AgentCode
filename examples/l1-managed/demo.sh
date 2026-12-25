#!/bin/bash
# Single-use operator example. All work happens on a synthetic import.
set -euo pipefail
umask 077
if [[ $# != 3 ]]; then
    echo "Usage: bash examples/l1-managed/demo.sh MODE INSTALLATION EXPECT_INSTALL" >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
mode=$1
installation=$2
pin=$3
case "$mode" in
    vim|sublime) suite=clangd ;;
    codex|handoff) suite=python ;;
    vim-move|codex-move) suite=move ;;
    *) echo "Use vim, vim-move, sublime, codex, codex-move or handoff" >&2; exit 2 ;;
esac
base="$(mktemp -d /private/tmp/l1-demo.XXXXXXXX)"
printf 'Operator records in %s\n' "$base" >&2
example=examples/l1-managed
cp -R "$example/source" "$base/input"
cp AGENT-PROTOCOL.md "$base/input/"

operate() {
    local operation=$1
    shift
    python3 -I -S -B scripts/l1_workspace.py "$operation" \
        --installation "$installation" --expect-install "$pin" \
        --volume "$base/volume" --control "$base/operator" "$@"
}
session_head() {
    python3 -I -S -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["head"])' "$1"
}
operate init --source "$base/input" --definition "$example/$suite.json" > "$base/init.json"
start="$(session_head "$base/init.json")"
run_client() {
    local kind=$1
    shift
    operate "$kind" --expect-head "$start" --checkpoints "$base/$kind.heads" "$@" > "$base/$kind.json"
    start="$(session_head "$base/$kind.json")"
    # Corroborate the final state against the independent log of successful calls.
    [[ "$start" == "$(tail -1 "$base/$kind.heads")" ]]
}

case "$mode" in
    vim) run_client vim --script "$example/fix.vim" ;;
    vim-move) run_client vim --script "$example/move.vim" ;;
    sublime) run_client sublime --open src/sample.c ;;
    codex)
        run_client codex --task 'Read src/add.py. Fix add to return a + b rather than subtract. Keep the two lines and the final newline. Run tests and stop to seal.'
        ;;
    codex-move)
        run_client codex --file-operations --max-calls 6 --task 'Move src/notes.txt to archive/notes.txt. In this exact order call read for src/notes.txt, read for archive/notes.txt, rename the source to the destination with their observed versions, test, stop. Do not edit or create.'
        ;;
    handoff)
        run_client codex --max-calls 1 --task 'Read src/add.py'
        run_client vim --script "$example/handoff.vim"
        ;;
esac
operate audit --expect-head "$start" > "$base/audit.json"
cat "$base/audit.json"
# An unfinished model turn or manually closed editor is not a successful demo.
operate export --expect-head "$start" --dest "$base/export" > "$base/export.json"
printf 'Sealed snapshot in %s/export\n' "$base" >&2
