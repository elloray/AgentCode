import AgentGuard.L1.Mediation.Sample

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor Project.Intent

/-- External cost. A direct mutation would cost one even with no audit
record. A successful read or write is charged at the effect, not at ACK. -/
def ioStep (f : Frame) : Bool :=
  match f.action with
  | .direct .. | .fire .. => true
  | _ => false

def inFlight : Phase → Nat
  | .sent t | .unknown t => if metered.contains t.req.call.tool then 1 else 0
  | _ => 0

def tally (s : State) : Nat := (events s.journal).countP charged + inFlight s.phase

theorem pending_limit {s} (reach : Reach Project.workspace s) : tally s ≤ 100 := by
  have booked := ProjectProof.committed_budget reach
  have live := (invariant reach).live
  cases ph : s.phase <;> simp only [ph,tally,inFlight,Nat.add_zero] <;> try exact booked
  all_goals
    rw [ph] at live
    have allow := (Project.workspace_iff ..).mp live.2.2
    have cap := allow.2.2.2.2.2.2.2.2
    split
    · rename_i mem
      have := cap (by simpa using mem)
      omega
    · omega

theorem keep_count {s c s'} (ok : advance Project.workspace s (Control.op c) = some s') :
    tally s' = tally s := by
  cases c <;> cases ph : s.phase <;>
    simp only [Control.op,advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at ok
  all_goals try contradiction
  all_goals first | subst s' | obtain ⟨cond,rfl⟩ := ok
  all_goals simp only [tally,ph,inFlight,append,events,List.map_cons,List.countP_cons,Record.event,
    charged,Bool.true_and,Nat.add_zero]
  all_goals try rfl
  all_goals try rcases cond with ⟨rfl,_⟩
  all_goals try rfl
  all_goals simp [metered,network]

theorem balance_io {g b h w} (cut : Confined g) (run : Mediation.Run g b h w) :
    h.countP ioStep = tally w.guardState := by
  induction run with
  | start => rfl
  | @next h u v a prior ok ih =>
    rw [List.countP_cons,ih]
    cases explain ok with
    | direct _ _ bad key => exact False.elim (bad (cut _ (holders prior _ key)))
    | manage en go => exact (keep_count go).symm
    | @fire q n ts now s fresh go =>
      rw [(execution_state ..).1]
      obtain ⟨phase,_,_,_,_,rfl⟩ := dispatch_evidence (reachable cut prior) go
      rw [refreshed]
      simp only [ioStep,tally,phase,inFlight,ite_true,Nat.add_zero]
      rcases q with ⟨p,o,k⟩
      cases k <;> rfl
    | _ => rfl

theorem actual_budget {g b h w} (valid : check g = true) (path : Mediation.Run g b h w) :
    h.countP ioStep ≤ 100 := by
  have cut := (check_iff g).mp valid
  rw [balance_io cut path]
  exact pending_limit (reachable cut path)

/-- This stronger bound uses the study's read-at-the-current-version
requirement. It does NOT follow from the baseline path-only policy. -/
def writing (f : Frame) : Bool :=
  match f.action with
  | .direct .. | .fire ⟨_,_,.write ..⟩ .. => true
  | _ => false

def Covers (w : World) (available : List Key) : Prop :=
  ∀ p o c, w.seen p o = some c → o ∈ available

theorem unused_reads {g b h w} (cut : Confined g) (run : Mediation.Run g b h w) :
    ∃ available, Covers w available ∧
      2 * h.countP writing + available.length = h.countP ioStep := by
  induction run with
  | start => exact ⟨[],(fun p o c eq => by cases eq),rfl⟩
  | @next h u v a prior ok ih =>
    obtain ⟨avail,covers,eq⟩ := ih
    simp only [List.countP_cons]
    cases explain ok with
    | direct _ _ bad key => exact False.elim (bad (cut _ (holders prior _ key)))
    | @fire q n ts now s fresh go =>
      rcases q with ⟨p,o,k⟩
      cases k with
      | read =>
        refine ⟨o :: avail,?_,?_⟩
        · intro who obj val seen
          simp only [execute] at seen
          split at seen
          · rename_i hit
            exact List.mem_cons.mpr (.inl hit.2)
          · exact List.mem_cons.mpr (.inr (covers _ _ _ seen))
        · simp only [writing,ioStep,List.length_cons,ite_true,Bool.false_eq_true,ite_false]
          omega
      | write ver x =>
        simp only [ready,decide_eq_true_eq] at fresh
        have priorRead := covers _ _ _ fresh.1
        refine ⟨avail.erase o,?_,?_⟩
        · intro who obj val seen
          simp only [execute] at seen
          split at seen
          · contradiction
          · rename_i miss
            exact (List.mem_erase_of_ne miss).mpr (covers _ _ _ seen)
        · have pos := List.length_pos_of_mem priorRead
          simp only [writing,ioStep,ite_true,List.length_erase_of_mem priorRead]
          omega
    | _ => exact ⟨avail,covers,eq⟩

theorem write_cap {g b h w} (valid : check g = true) (path : Mediation.Run g b h w) :
    h.countP writing ≤ 50 := by
  have cap := actual_budget valid path
  obtain ⟨_,_,eq⟩ := unused_reads ((check_iff g).mp valid) path
  omega

end Mediation
