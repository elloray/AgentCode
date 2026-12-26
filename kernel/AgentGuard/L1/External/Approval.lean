import AgentGuard.L1.Runtime.OwnerSettlement

/-! Independent authorization and settlement. One instance for one immutable
approval slot. Arbitrary desktop data can reach the query port. Only the
independent operator port can mint a reservation. The receiver obtains its
old head and clock from the destination, never from that desktop. -/
namespace AgentGuard.L1.Runtime.External.Receiver
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Settlement

inductive Input where
  | desk (payload : String)
  | operator (z : Chain.Release) (raw : String)
  | destination (head : String) (now : Nat)
  | crash

def lower : Input → Op
  | .desk _ => .query
  | .operator z raw => .reserve z raw
  | .destination head now => .update head now
  | .crash => .crash

abbrev Events := Nat → Input
def state (e : Events) : Nat → Settlement.State
  | 0 => .fresh
  | n+1 => (step (state e n) (lower (e n))).1

def sent (e : Events) (n : Nat) := (step (state e n) (lower (e n))).2

theorem admissible (e : Events) (n : Nat) : permits (state e n) := by
  induction n with
  | zero => exact True.intro
  | succ n ih => exact stable ih _

theorem claim {s : Settlement.State} {x : Input} {z raw}
    (h : (step s (lower x)).1 = .claimed z raw) :
    s = .claimed z raw ∨ x = .operator z raw := by
  cases s with
  | consumed => cases x <;> contradiction
  | fresh =>
    cases x with
    | operator => simp only [lower,step] at h; split at h <;> simp_all
    | _ => contradiction
  | claimed =>
    cases x with
    | destination => simp only [lower,step] at h; split at h <;> contradiction
    | crash => contradiction
    | _ => exact .inl h

theorem prior {e : Events} {n z raw} (h : state e n = .claimed z raw) :
    ∃ i, i < n ∧ e i = .operator z raw := by
  induction n with
  | zero => cases h
  | succ n ih =>
    rcases claim (s:=state e n) (x:=e n) h with old|here
    · obtain ⟨i,lt,op⟩ := ih old
      exact ⟨i,Nat.lt_succ_of_lt lt,op⟩
    · exact ⟨n,Nat.lt_succ_self n,here⟩

theorem provenance {e n id} (ok : sent e n = some id) :
    ∃ i z raw actual now, i < n ∧ e i = .operator z raw ∧ e n = .destination actual now ∧
      Wire.publication z raw = some (.publish raw) ∧ Chain.authorize z = true ∧
      z.approved = z.measured ∧ z.approved.ref = "refs/heads/main" ∧
      actual = z.approved.old ∧ id = z.approved.commitId ∧
      z.now ≤ now ∧ now < z.approved.expiry ∧ state e (n+1) = .consumed ∧
      ∃ r, z.history.passed = some r ∧ z.history.objects = z.approved.objects ∧
        r.indices = List.range z.history.scope.cases ∧ r.indices ≠ [] ∧ r.status = 0 := by
  have inv := admissible e n
  obtain ⟨z,raw,head,now,claimed,atDest,valid,agree,ref,old,eq,lo,hi,spent⟩ :=
    issue (s:=state e n) (op:=lower (e n)) inv ok
  obtain ⟨i,lt,action⟩ := prior claimed
  rw [claimed] at inv
  have dest : e n = .destination head now := by
    cases h : e n <;> rw [h] at atDest <;> simp [lower] at atDest
    obtain ⟨rfl,rfl⟩ := atDest
    rfl
  obtain ⟨_,_,r,_,_,_,s,_,pass,_,_,_,_,_,_,_,same,matchObj,all,nonempty,status⟩ :=
    Chain.publication_provenance valid
  exact ⟨i,z,raw,head,now,lt,action,dest,inv,valid,agree,ref,old,eq,lo,hi,spent,
         r,pass,same.symm.trans matchObj,all,nonempty,status⟩

theorem no_operator {e n} (absent : ∀ i, i < n → ∀ z raw, e i ≠ .operator z raw) :
    sent e n = none := by
  cases h : sent e n with
  | none => rfl
  | some id =>
    obtain ⟨i,z,raw,_,_,before,trigger,_⟩ := provenance h
    exact False.elim (absent i before z raw trigger)

theorem no_reissue {e i j id} (ok : sent e i = some id) (later : i < j) : sent e j = none := by
  obtain ⟨_,_,_,_,_,_,_,_,_,_,_,_,_,_,_,_,used,_⟩ := provenance ok
  have forever : ∀ n, i+1 ≤ n → state e n = .consumed := by
    intro n le
    induction le with
    | refl => exact used
    | @step n _ ih => rw [state,ih]; cases e n <;> rfl
  rw [sent,forever j later]
  cases e j <;> rfl

end AgentGuard.L1.Runtime.External.Receiver
