import AgentGuard.Plugin

namespace AgentGuard.Examples

/-!
# Example Layer-3 Expert Lean 4 Plugin: `financeLedgerPlugin`

Demonstrates how a security or finance engineering team authors a compiled
Lean 4 domain plugin with its own machine-checked theorems on top of `AgentGuard`.
-/

def isLedgerPath (p : CanonPath) : Bool :=
  p.any (fun seg => seg == "ledger" || seg == "settlement" || seg.startsWith "ledger_")

def dualControlTag : String := "finance:dual-control"

def financeCheck (_pol : Policy) (s : GuardState) (a : AgentAction) : Option Violation :=
  match a with
  | .fsWrite path | .fsCreate path | .fsDelete path =>
    if isLedgerPath path && !s.approvals.contains dualControlTag then
      some {
        code := "financePluginLedgerProtected"
        theoremName := "finance_plugin_protects_ledger"
        message := s!"[plugin:finance] Modifying ledger/settlement path '{pathToString path}' requires dual-control approval."
        neededApproval := some dualControlTag
        repairHint := s!"Request dual-control host approval '{dualControlTag}' before touching ledger/settlement files."
      }
    else none
  | .httpRequest host method _ =>
    if method != "GET" && method != "HEAD" && s.stepCount >= 20 then
      some {
        code := "financePluginLateHttpMutation"
        theoremName := "finance_plugin_blocks_late_http_mutation"
        message := s!"[plugin:finance] Mutating HTTP {method} to '{host}' is blocked after step 20 (current={s.stepCount})."
        repairHint := "Use read-only GET/HEAD requests or open a fresh bounded session for external mutations."
      }
    else none
  | _ => none

def financeLedgerPlugin : GuardPlugin := {
  name := "finance"
  theoremRef := "finance_plugin_protects_ledger"
  check := financeCheck
}

/-- Domain Theorem F1: Under any plugin list containing `financeLedgerPlugin`,
    writing to a ledger/settlement path without dual-control approval is mathematically impossible. -/
theorem finance_plugin_protects_ledger
    (plugins : List GuardPlugin) (pol : Policy) (s : GuardState) (path : CanonPath)
    (hin : financeLedgerPlugin ∈ plugins)
    (hled : isLedgerPath path = true)
    (hnoapp : s.approvals.contains dualControlTag = false) :
    (stepWithPlugins plugins pol s (.fsWrite path)).isAllow = false := by
  let v : Violation := {
    code := "financePluginLedgerProtected"
    theoremName := "finance_plugin_protects_ledger"
    message := s!"[plugin:finance] Modifying ledger/settlement path '{pathToString path}' requires dual-control approval."
    neededApproval := some dualControlTag
    repairHint := s!"Request dual-control host approval '{dualControlTag}' before touching ledger/settlement files."
  }
  have hv : financeLedgerPlugin.check pol s (.fsWrite path) = some v := by
    simp only [financeLedgerPlugin, financeCheck, hled, hnoapp, Bool.not_false, Bool.and_self, ↓reduceIte, v]
  exact plugin_veto_always_enforced plugins financeLedgerPlugin pol s (.fsWrite path) v hin hv

/-- Domain Theorem F2: Under `financeLedgerPlugin`, mutating HTTP requests
    after step 20 are unconditionally blocked. -/
theorem finance_plugin_blocks_late_http_mutation
    (plugins : List GuardPlugin) (pol : Policy) (s : GuardState)
    (host method : String) (hasBody : Bool)
    (hin : financeLedgerPlugin ∈ plugins)
    (hnotget : method != "GET")
    (hnothead : method != "HEAD")
    (hstep : s.stepCount >= 20) :
    (stepWithPlugins plugins pol s (.httpRequest host method hasBody)).isAllow = false := by
  let v : Violation := {
    code := "financePluginLateHttpMutation"
    theoremName := "finance_plugin_blocks_late_http_mutation"
    message := s!"[plugin:finance] Mutating HTTP {method} to '{host}' is blocked after step 20 (current={s.stepCount})."
    repairHint := "Use read-only GET/HEAD requests or open a fresh bounded session for external mutations."
  }
  have hv : financeLedgerPlugin.check pol s (.httpRequest host method hasBody) = some v := by
    simp [financeLedgerPlugin, financeCheck, hnotget, hnothead, hstep, v]
  exact plugin_veto_always_enforced plugins financeLedgerPlugin pol s (.httpRequest host method hasBody) v hin hv

end AgentGuard.Examples
