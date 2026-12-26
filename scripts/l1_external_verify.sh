#!/usr/bin/env bash
# End-to-end local acceptance. Only new private synthetic areas are enrolled.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export CARGO_NET_OFFLINE=true
python=(python3 -I -S -B)
if [[ $# -lt 2 || $# -gt 5 ]]; then
    echo "Usage: bash scripts/l1_external_verify.sh MODE NEW_OUTPUT [INSTALLATION EXPECT_INSTALL] [NEW_OTHER_VOLUME_DIR]" >&2
    exit 2
fi
mode=$1
out=$2
shift 2
proof=pipe
install_dir=
options=()
case "$mode" in
    pipe) ;;
    vim|codex|local-apps)
        [[ $# -ge 2 && $1 == /* && $2 =~ ^[0-9a-f]{64}$ ]] || exit 2
        install_dir=$1
        options+=(--installation "$1" --expect-install "$2" --clients)
        case "$mode" in
            vim) options+=(vim); proof=vim ;;
            codex) options+=(app-server codex); proof=codex ;;
            local-apps) options+=(vim app-server sublime codex); proof=codex ;;
        esac
        shift 2 ;;
    *) echo "Use pipe, vim, codex or local-apps" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
if [[ $# == 1 ]]; then
    [[ $1 == /* ]] || exit 2
    options+=(--other "$1")
fi
"${python[@]}" - "$PWD" "$install_dir" "$out" "$@" <<'PY'
from pathlib import Path
import sys
repo, install, *args = sys.argv[1:]
destinations = list(map(Path, args))
reserved = [Path(repo).resolve()] + ([Path(install).resolve(strict=True)] if install else [])
for p in destinations:
    if p.exists() or p.is_symlink() or p.resolve() != p or not p.parent.is_dir():
        raise ValueError("use new, canonical output directories under existing parents")
    if any(p.is_relative_to(r) for r in reserved):
        raise ValueError("output must be outside the checkout and installation")
if len({p.parent.stat().st_dev for p in destinations}) != len(destinations):
    raise ValueError("the optional second directory must be on another filesystem")
PY
if [[ -n $install_dir ]]; then
    "${python[@]}" scripts/l1_workspace.py verify-install --installation "$install_dir" \
        --expect-install "${options[3]}"
fi
mkdir -m 700 "$out"
read_field() {
    "${python[@]}" -c 'import json,sys
d=json.load(open(sys.argv[1]))
for k in sys.argv[2:]:
    d=d[k]
print(d)' "$@"
}
"${python[@]}" scripts/l1_authority.py build --grade authority-local --out "$out/release" \
    --proof-dir "$out/proofs" > "$out/build.json" 2> "$out/build.log"
pin="$(read_field "$out/build.json" build)"
shared=(--grade authority-local --release "$out/release" --expect-build "$pin" --proof-dir "$out/proofs")
"${python[@]}" scripts/l1_external_acceptance.py run "${shared[@]}" --out "$out/tests" \
    ${options[@]+"${options[@]}"} 2> >(tee "$out/tests.log" >&2) | tee "$out/acceptance.json"
report="$(read_field "$out/acceptance.json" report)"
"${python[@]}" scripts/l1_external_acceptance.py check "${shared[@]}" --results "$out/tests" \
    --expect-report "$report" > "$out/check.json"
cmp "$out/acceptance.json" "$out/check.json"
case "$proof" in
    pipe) folder=test_evidence ;;
    *) folder=test_$proof ;;
esac
run="$(read_field "$out/acceptance.json" runs "$proof")"
"${python[@]}" scripts/l1_external_proof.py check --grade authority-local \
    --run "$out/tests/$folder/run.json" --expect-run "$run" --out "$out/observation" \
    2>&1 | tee "$out/observation.log"
printf 'Keep these digests separately from the local output.\nBuild %s\nReport %s\nRun %s\n' \
    "$pin" "$report" "$run"
