#!/usr/bin/env bash
# The two NEW directories must be on different mounted devices.
set -euo pipefail
umask 077
if [[ $# != 4 || $1 != /* || $3 != /* || $4 != /* || ! $2 =~ ^[0-9a-f]{64}$ ]]; then
    echo "Usage: bash scripts/l1_owner_verify.sh INSTALLATION EXPECT_INSTALL NEW_OUTPUT NEW_WITNESSES" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
install_dir=$1
pin=$2
out=$3
witness=$4
python3 -I -S -B - "$PWD" "$install_dir" "$out" "$witness" <<'PY'
from pathlib import Path
import sys
repo, install, out, witness = map(Path, sys.argv[1:])
for p in (out, witness):
    if p.exists() or p.is_symlink() or p.resolve() != p or not p.parent.is_dir():
        raise ValueError("use new, canonical output directories under existing parents")
    if any(p.is_relative_to(x) for x in (repo.resolve(), install.resolve())):
        raise ValueError("use output outside the checkout and installation")
if out.parent.stat().st_dev == witness.parent.stat().st_dev:
    raise ValueError("complete owner acceptance requires two mounted volumes")
PY
python3 -I -S -B scripts/l1_workspace.py verify-install --installation "$install_dir" --expect-install "$pin"
mkdir -m 700 "$out"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}" cargo test --offline --locked --manifest-path proxy/Cargo.toml \
    deployment::owner 2>&1 | tee "$out/register.log"
grep -Eq 'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored' "$out/register.log"
python3 -I -S -B scripts/l1_owner_acceptance.py --installation "$install_dir" --expect-install "$pin" \
    --out "$out/tests" --witness-base "$witness" 2>&1 | tee "$out/tests.log"
receipt="$(awk '/^Owner results / {print $3}' "$out/tests.log")"
[[ "$receipt" =~ ^[0-9a-f]{64}$ ]]
python3 -I -S -B scripts/l1_owner_proof.py --capture "$out/tests" --expect-results "$receipt" \
    --installation "$install_dir" --expect-install "$pin" --out "$out/observed" 2>&1 | tee "$out/proof.log"
evidence="$(awk '/^Owner evidence / {print $3}' "$out/proof.log")"
[[ "$evidence" =~ ^[0-9a-f]{64}$ ]]
python3 -I -S -B scripts/l1_owner_evidence_tests.py --replay "$out/observed" \
    --expect-evidence "$evidence" 2>&1 | tee "$out/controls.log"
python3 -I -S -B scripts/l1_owner_validation.py --collect "$out" \
    --expect-evidence "$evidence" 2>&1 | tee "$out/validation.log"
validation="$(awk '/^Owner validation / {print $3}' "$out/validation.log")"
[[ "$validation" =~ ^[0-9a-f]{64}$ ]]
python3 -I -S -B scripts/l1_owner_validation.py --check "$out/observed" --expect-validation "$validation"
printf 'Keep the evidence digest %s and validation digest %s independently of %s/observed\n' \
    "$evidence" "$validation" "$out"
