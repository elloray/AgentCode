#!/usr/bin/env bash
# Run only the supplied synthetic addition fixture and its private Git receiver.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
if [[ $# != 3 && $# != 5 ]]; then
    echo "Usage: bash examples/l1-external/demo.sh CLIENT RELEASE EXPECT_BUILD [INSTALLATION EXPECT_INSTALL]" >&2
    exit 2
fi
client=$1
release=$2
pin=$3
opt=()
case "$client" in
    pipe) [[ $# == 3 ]] || exit 2 ;;
    codex|vim)
        [[ $# == 5 ]] || exit 2
        opt+=(--installation "$4" --expect-install "$5") ;;
    *) exit 2 ;;
esac
base="$(mktemp -d /private/tmp/l1-external-demo.XXXXXXXX)"
printf 'Synthetic observation under %s\n' "$base" >&2
python3 -I -S -B scripts/l1_external_proof.py collect --grade authority-local \
    --client "$client" --release "$release" --expect-build "$pin" \
    --out "$base/demo" ${opt[@]+"${opt[@]}"} | tee "$base/summary.json"
