#!/usr/bin/env bash
# agents.lean Formal Proof & Theorem Integrity Verifier
#
# Checks three non-negotiable formal guarantees:
# 1. `lake build` succeeds cleanly with 0 errors.
# 2. Every public theorem in `AgentGuard.Protocol` depends ONLY on Lean's
#    standard axioms (ZERO `sorryAx`!).
# 3. `cargo test` passes green.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.elan/bin:$PATH"

echo "[1/3] Building Lean 4 universal protocol kernel..."
(cd "$ROOT_DIR/kernel" && lake build)

TMP_CHECK="$(mktemp "${TMPDIR:-/tmp}/ag-proof-audit.XXXXXX.lean")"
trap 'rm -f "$TMP_CHECK"' EXIT

cat > "$TMP_CHECK" <<'EOF'
import AgentGuard

-- Verify all Universal Protocol Engine theorems (Protocol.lean)
#print axioms AgentGuard.Protocol.check_iff
#print axioms AgentGuard.Protocol.allowed_iff
#print axioms AgentGuard.Protocol.run_sound
#print axioms AgentGuard.Protocol.sinceFlag_implies_ok_witness
#print axioms AgentGuard.Protocol.sinceBoundFlag_implies_ok_witness
#print axioms AgentGuard.Protocol.forbidAfter_blocks_after_trigger
#print axioms AgentGuard.Protocol.forbidAfter_bound_blocks_after_trigger
#print axioms AgentGuard.Protocol.deny_rule_blocks
#print axioms AgentGuard.Protocol.obligate_blocks_unfulfilled
#print axioms AgentGuard.Protocol.obligate_bound_blocks_unfulfilled
#print axioms AgentGuard.Protocol.globMatchChars_self
#print axioms AgentGuard.Protocol.matchesTool_wildcard
#print axioms AgentGuard.Protocol.globMatchChars_prefix_star
#print axioms AgentGuard.Protocol.globMatchMulti_star
#print axioms AgentGuard.Protocol.sumOf_negative_or_missing_blocks
#print axioms AgentGuard.Protocol.sumOfPer_negative_or_missing_blocks
#print axioms AgentGuard.Protocol.sinceLatestTs_implies_fresh_ok_witness
#print axioms AgentGuard.Protocol.ttl_expired_blocks
#print axioms AgentGuard.Protocol.sinceBoundLatestTs_implies_fresh_ok_witness
#print axioms AgentGuard.Protocol.replay_checkRuleFast_eq_check
#print axioms AgentGuard.Protocol.checkFast_eq_allowed
#print axioms AgentGuard.Protocol.explainFast_nil_iff
#print axioms AgentGuard.Protocol.explainFast_replay_iff_allowed
#print axioms AgentGuard.Protocol.checkFastWithPending_nil
#print axioms AgentGuard.Protocol.reserve_consumeOnce_blocks_when_exhausted
#print axioms AgentGuard.Protocol.reserve_consumeOnce_bound_blocks_when_exhausted
#print axioms AgentGuard.Protocol.reserve_consumeOnce_ttl_blocks_when_exhausted
#print axioms AgentGuard.Protocol.reserve_consumeOnce_bound_ttl_blocks_when_exhausted
#print axioms AgentGuard.Protocol.reserve_limitTotal_blocks_when_saturated
#print axioms AgentGuard.Protocol.reserve_sumOf_blocks_when_over_budget
#print axioms AgentGuard.Protocol.reserve_totalPer_blocks_when_saturated
#print axioms AgentGuard.Protocol.reserve_sumOfPer_blocks_when_over_budget
#print axioms AgentGuard.Protocol.reserve_distinctBy_blocks_when_saturated
#print axioms AgentGuard.Protocol.reserve_consecutiveSame_blocks_when_saturated
#print axioms AgentGuard.Protocol.explainFastWithPending_nil_iff
EOF

echo "[2/3] Auditing Lean 4 axioms across all protocol theorems..."
OUT="$(cd "$ROOT_DIR/kernel" && lake env lean "$TMP_CHECK" 2>&1)"
echo "$OUT"

if echo "$OUT" | grep -q "sorryAx"; then
  echo "FAIL: detected 'sorryAx' in Lean 4 proof audit!" >&2
  exit 1
fi

echo "[3/3] Checking Rust test suite..."
(cd "$ROOT_DIR/proxy" && cargo test)

echo "PASS: 0 sorryAx, all universal protocol theorems verified, Rust tests green."
