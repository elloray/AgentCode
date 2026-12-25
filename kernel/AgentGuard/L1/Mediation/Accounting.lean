import AgentGuard.L1.Mediation.Snapshots

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
open Project.Intent

def count (s : Assets) := s.disclosed.length + s.edits + s.packets.length + s.pushes.length
def forces (branch : String) (p : Publication) := p.force && p.branch == branch
def grants (branch : String) (g : String) := g == branch

theorem session {b s} (r : Possible b s) : Project.Session (history s.monitor) [] := by
  induction r with
  | start => exact .start
  | @next s t a ts path ok ih =>
    obtain ⟨_,same,allowed⟩ := transition (reachable path) (committed ok).2.1
    rw [same]
    cases a with
    | stop => exact ih
    | _ =>
      apply Project.Session.commit (left := []) (right := [])
      apply Project.Session.reserve _ ih
      rw [checkFastWithPending_nil,checkFast_eq_allowed]
      exact (Project.workspace_iff ..).mpr allowed

theorem cost {b s} (r : Possible b s) :
    count s.items = (history s.monitor).countP charged := by
  induction r with
  | start => rfl
  | @next s t a ts path ok ih =>
    obtain ⟨_,go,effect⟩ := committed ok
    rw [effect,(transition (reachable path) go).2.1]
    unfold count at ih ⊢
    cases a with
    | stop => exact ih
    | test | operator =>
      simp only [extend,applyIO,List.countP_cons]
      exact ih
    | client p c =>
      have metered : charged (success ts (.client p c)) = true := by cases c <;> rfl
      simp only [extend,List.countP_cons,metered,ite_true]
      cases c <;> simp only [applyIO,List.length_cons] <;> omega

theorem budget {b s} (r : Possible b s) : count s.items ≤ 100 := by
  rw [cost r]
  exact ProjectProof.committed_budget (reachable r)

theorem bills {b s} (r : Possible b s) (name : String) :
    s.items.pushes.countP (forces name) = (history s.monitor).countP (used (.str name)) ∧
    s.items.approvals.countP (grants name) = (history s.monitor).countP (approval (.str name)) := by
  induction r with
  | start => exact ⟨rfl,rfl⟩
  | @next s t a ts path ok ih =>
    obtain ⟨_,go,eff⟩ := committed ok
    rw [eff,(transition (reachable path) go).2.1]
    cases a with
    | stop => exact ih
    | operator k =>
      have credit : approval (.str name) (success ts (.operator k)) = grants name k := by
        apply Bool.eq_iff_iff.mpr
        change (_ && _ && (some (Val.str k) == some (Val.str name))) = true ↔ _
        simp [grants,success,describe]
      simp only [applyIO,extend,List.countP_cons,credit,ih.1,ih.2]
      exact ⟨rfl,True.intro⟩
    | test => exact ih
    | client p c =>
      cases c with
      | push br force =>
        have debit : used (.str name) (success ts (.client p (.push br force))) =
            forces name ⟨br,force,s.items.files s.items.files.artifact⟩ := by
          apply Bool.eq_iff_iff.mpr
          change (true && true && !(some (Val.bool force) == some (.bool false)) &&
            (some (Val.str br) == some (.str name))) = true ↔ _
          cases force <;> simp [forces]
        simp only [applyIO,extend,List.countP_cons,debit,ih.1,ih.2]
        exact ⟨True.intro,rfl⟩
      | _ => exact ih

theorem approvals {b s} (r : Possible b s) (name : String) :
    s.items.pushes.countP (forces name) ≤ s.items.approvals.countP (grants name) := by
  obtain ⟨uses,issued⟩ := bills r name
  rw [uses,issued]
  exact Project.session_approvals (session r) (.str name)

end Gateway

namespace Gateway
theorem credit_before {b s t p branch ts} (r : Possible b s)
    (ok : commit s (.client p (.push branch true)) ts = some t) :
    s.items.pushes.countP (forces branch) < s.items.approvals.countP (grants branch) := by
  have cap := approvals (Possible.next r ok) branch
  have credit : forces branch ⟨branch,true,s.items.files s.items.files.artifact⟩ = true := by simp [forces]
  rw [(committed ok).2.2] at cap
  simp only [applyIO,List.countP_cons,credit,ite_true] at cap
  exact cap

theorem batch_reachable {b s} (r : Possible b s) (xs : List (Input × Nat)) :
    Possible b (batch s xs) := by
  induction xs generalizing s with
  | nil => exact r
  | cons pair rest ih => exact ih (attempted r pair.1 pair.2)

theorem no_cost_bypass {b s a ts t} (r : Possible b s) (ok : commit s a ts = some t)
    (changed : t.items.files ≠ s.items.files ∨ t.items.disclosed ≠ s.items.disclosed ∨
      t.items.packets ≠ s.items.packets ∨ t.items.pushes ≠ s.items.pushes) :
    (∃ p c, a = .client p c) ∧ count t.items = count s.items + 1 ∧ count t.items ≤ 100 := by
  refine ⟨?_,?_,budget (.next r ok)⟩
  · rw [(committed ok).2.2] at changed
    cases a with
    | client p c => exact ⟨p,c,rfl⟩
    | _ => simp [applyIO] at changed
  · rw [(committed ok).2.2] at changed ⊢
    cases a with
    | client p c => cases c <;> simp only [applyIO,count,List.length_cons] <;> omega
    | _ => simp [applyIO] at changed

end Gateway

end Mediation
