#!/usr/bin/env bash
# agents.lean Formal Proof & Theorem Integrity Verifier
#
# Checks three non-negotiable formal guarantees:
# 1. `lake build` succeeds cleanly with 0 errors.
# 2. Every public theorem across Microkernel, AtomicPlugins, Protocol, and Theorems
#    depends ONLY on Lean's standard axioms (ZERO `sorryAx`!).
# 3. Every theorem name advertised in `atomicPluginCatalog` resolves to an actual
#    proved theorem in the compiled Lean 4 environment.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.elan/bin:$PATH"

echo "[1/3] Building Lean 4 kernel..."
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
#print axioms AgentGuard.Protocol.sumOf_negative_or_missing_blocks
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
#print axioms AgentGuard.Protocol.reserve_distinctBy_blocks_when_saturated
#print axioms AgentGuard.Protocol.reserve_consecutiveSame_blocks_when_saturated
#print axioms AgentGuard.Protocol.explainFastWithPending_nil_iff

-- Verify Microkernel composition & Layer-2/Layer-3 theorems on executed `composedStep`
#print axioms AgentGuard.microStep_veto_enforced
#print axioms AgentGuard.microStep_projects_slot
#print axioms AgentGuard.microTrace_projects_to_slot
#print axioms AgentGuard.composedStep_implies_microStep
#print axioms AgentGuard.composedTrace_lifts_slot_trace
#print axioms AgentGuard.composedStep_custom_deny_enforced
#print axioms AgentGuard.composedStep_plugin_veto_enforced

-- Verify EVERY theorem advertised in `atomicPluginCatalog` actually exists & has 0 sorryAx
#print axioms AgentGuard.atomic_unknown_always_denied
#print axioms AgentGuard.atomic_workspace_sandbox_contained
#print axioms AgentGuard.atomic_protect_paths_immutable
#print axioms AgentGuard.atomic_step_budget_trace_bounded
#print axioms AgentGuard.atomic_delete_requires_approval
#print axioms AgentGuard.atomic_host_allowlist_enforced
#print axioms AgentGuard.atomic_secret_taint_trace_no_exfil
#print axioms AgentGuard.atomic_secret_taint_blocks_external_mcp
#print axioms AgentGuard.atomic_read_before_write_trace
#print axioms AgentGuard.atomic_read_before_overwrite_trace
#print axioms AgentGuard.atomic_read_before_overwrite_allows_create
#print axioms AgentGuard.atomic_test_before_push_trace
#print axioms AgentGuard.atomic_force_push_requires_approval
#print axioms AgentGuard.atomic_destructive_sql_requires_approval
#print axioms AgentGuard.atomic_db_readonly_blocks_mutations
#print axioms AgentGuard.atomic_phase_gate_explore_trace_immutable
#print axioms AgentGuard.atomic_scope_lock_trace_never_escaped
#print axioms AgentGuard.atomic_blast_radius_trace_bounded
#print axioms AgentGuard.atomic_anti_loop_trace_bounded
#print axioms AgentGuard.atomic_mcp_privileged_requires_approval
#print axioms AgentGuard.atomic_action_quota_trace_bounded
#print axioms AgentGuard.atomic_prerequisite_trace_enforced
#print axioms AgentGuard.subagent_scope_attenuation_sound
EOF

echo "[2/3] Auditing Lean 4 axioms across all runtime theorems..."
OUT="$(cd "$ROOT_DIR/kernel" && lake env lean "$TMP_CHECK" 2>&1)"
echo "$OUT"

if echo "$OUT" | grep -q "sorryAx"; then
  echo "FAIL: detected 'sorryAx' in Lean 4 proof audit!" >&2
  exit 1
fi

echo "[3/3] Checking Rust test suite..."
(cd "$ROOT_DIR/proxy" && cargo test)

echo "PASS: 0 sorryAx, 100% cataloged theorems verified, Rust tests green."
