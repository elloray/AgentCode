import AgentGuard.L1.Mediation.Dynamics

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

/-- The antecedent is a difference of *actual store cells*. It is not a
claim that a line describing this change was ever written to a log. -/
theorem changed {g b h w a w'} (cut : Confined g) (run : Mediation.Run g b h w)
    (go : step g w a = some w') {o} (delta : w'.disk o ≠ w.disk o) :
    ∃ p v x n ts now,
      let q : Task := ⟨p,o,.write v x⟩
      a = .fire q n ts now ∧ ready w q = true ∧
      advance Project.workspace w.guardState (.dispatch (ticket q n ts) now) =
        some w'.guardState ∧ w'.disk = put w.disk o x := by
  cases explain go with
  | direct _ _ bad key => exact False.elim (bad (cut _ (holders run _ key)))
  | @fire q n ts now s fresh ok =>
    rcases q with ⟨p,k,j⟩
    cases j with
    | read => exact absurd rfl delta
    | write v x =>
      have same : o = k := by
        apply Classical.byContradiction
        intro other
        exact delta (by simp [execute,put,other])
      subst k
      exact ⟨p,v,x,n,ts,now,rfl,fresh,ok,rfl⟩
  | _ => exact absurd rfl delta

theorem protected_unchanged {g b h w} (cut : Confined g) (run : Mediation.Run g b h w)
    (o : Key) (keep : Project.Intent.protectedPath (some (.str o))) :
    w.disk o = b o := by
  induction run with
  | start => rfl
  | @next _ w w' a earlier ok ih =>
    apply Eq.trans _ ih
    apply Classical.byContradiction
    intro diff
    obtain ⟨p,v,x,n,ts,now,_,_,send,_⟩ := changed cut earlier ok diff
    have allowed := ProjectProof.nine_at_dispatch (reachable cut earlier) send
    exact (allowed.2.2.2.1 (by exact List.Mem.head _)) keep

/-- For every possible choice of untrusted commands and arbitrary length.
An unsuccessful request can be represented by an explicit silent transition. -/
def Immutable (g : Layout) (b : Disk) : Prop :=
  ∀ h w, Mediation.Run g b h w → ∀ o : Key, Project.Intent.protectedPath (some (.str o)) →
    w.disk o = b o

end Mediation
