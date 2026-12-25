#!/bin/bash
# Full macOS acceptance with a separately retained receipt for proof capture.
set -euo pipefail
umask 077
if [[ $# != 3 || $3 != /* ]]; then
    echo "Usage: bash scripts/l1_managed_verify.sh INSTALLATION EXPECT_INSTALL NEW_ABSOLUTE_OUTPUT" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
install_dir=$1
pin=$2
out=$3
mkdir -m 700 "$out"
python3 -I -S -B scripts/l1_workspace.py verify-install --installation "$install_dir" --expect-install "$pin"
python3 -B scripts/l1_managed_acceptance.py --installation "$install_dir" \
    --expect-install "$pin" --out "$out/tests" 2>&1 | tee "$out/tests.log"
receipt="$(awk '/^Acceptance evidence / {print $3}' "$out/tests.log")"
if [[ ! "$receipt" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Every registered client is required for the managed proof." >&2
    exit 1
fi
python3 -B scripts/l1_managed_proof.py --capture "$out/tests" --expect-results "$receipt" \
    --installation "$install_dir" --expect-install "$pin" --out "$out/observed" 2>&1 | tee "$out/proof.log"
evidence="$(awk '/^Managed evidence / {print $3}' "$out/proof.log")"
[[ "$evidence" =~ ^[0-9a-f]{64}$ ]]
python3 -B scripts/l1_managed_evidence_tests.py --replay "$out/observed" \
    --expect-evidence "$evidence" 2>&1 | tee "$out/controls.log"
printf 'Keep the evidence digest independently of %s/observed\n' "$out"
