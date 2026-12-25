#!/usr/bin/env bash
# agents.lean Formal Proof & Theorem Integrity Verifier
#
# Checks the protocol, production L1 proofs and Rust integration:
# 1. `lake build` succeeds cleanly with 0 errors.
# 2. Every public theorem in `AgentGuard.Protocol` depends ONLY on Lean's
#    standard axioms (ZERO `sorryAx`!).
# 3. Every public L1 theorem passes the same check and fresh replay.
# 4. `cargo test` passes green.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.elan/bin:$PATH"

echo "[1/4] Building Lean 4 universal protocol kernel..."
(cd "$ROOT_DIR/kernel" && lake build)

TMP_AUDIT="$(mktemp -d "${TMPDIR:-/tmp}/ag-proof-audit.XXXXXX")"
TMP_CHECK="$TMP_AUDIT/Audit.lean"
trap 'rm -f "$TMP_CHECK" && rmdir "$TMP_AUDIT"' EXIT

# Collect public theorem names from the source, then ask Lean for each
# transitive axiom set. Missing theorems and non-standard axioms both fail.
echo "[2/4] Auditing Lean 4 axioms across all protocol theorems..."
python3 - "$ROOT_DIR/kernel" "$TMP_CHECK" <<'PYTHON'
import pathlib, re, subprocess, sys
root, tmp = map(pathlib.Path, sys.argv[1:])
names = re.findall(r"^theorem\s+([^\s(]+)", (root / "AgentGuard/Protocol.lean").read_text(), re.M)
if not names or len(names) != len(set(names)):
    raise SystemExit("Missing or repeated public theorem names")
# The executable imports the production router directly. A fresh build
# does not precompile the optional AgentGuard umbrella module.
tmp.write_text("import AgentGuard.Protocol\n" + "".join(f"#print axioms AgentGuard.Protocol.{n}\n" for n in names))
scope = root / "ScopeChecks.lean"
checks = re.findall(r"^theorem\s+([^\s(]+)", scope.read_text(), re.M)
if checks and sorted(checks) != sorted(re.findall(r"^#print axioms (\S+)", scope.read_text(), re.M)):
    raise SystemExit("ScopeChecks must print every regression theorem's axioms")
for file, expected in [(tmp, len(names)), (scope, len(checks))]:
    result = subprocess.run(["lake", "env", "lean", str(file)], cwd=root, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout)
    result.check_returncode()
    rows = re.findall(r"depends on axioms:\s*\[([^]]*)\]|does not depend on any axioms", result.stdout)
    if not rows or (expected is not None and len(rows) != expected):
        raise SystemExit("Incomplete axiom audit")
    for row in rows:
        other = {x.strip() for x in row.split(",")} - {"", "propext", "Classical.choice", "Quot.sound"}
        if other:
            raise SystemExit(f"Unexpected axiom(s): {other}")
    print(f"{len(rows)} theorems checked")
PYTHON

echo "[3/4] Auditing L1 proofs and replaying from a fresh environment..."
python3 -B "$ROOT_DIR/scripts/verify_l1.py"

echo "[4/4] Checking Rust test suite..."
(cd "$ROOT_DIR/proxy" && cargo test --locked)

echo "PASS: 0 sorryAx, all universal protocol theorems verified, Rust tests green."
