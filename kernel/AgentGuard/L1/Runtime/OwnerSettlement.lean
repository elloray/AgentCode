import AgentGuard.L1.Runtime.OwnerWire

/-!
The approval slot is write-once and tied to the terminal page. Creation
hands one non-persistent continuation to the caller. A lost continuation
is never reconstructed. The actual Git compare-and-swap and the clock
used just before invoking it are primitive assumptions.
-/
namespace AgentGuard.L1.Runtime.Owner.Settlement

/-- Historical validation as of claim time. The query requires a consumed
slot, has no instruction-valued result and cannot be sent to a writer. -/
def recorded (z : Chain.Release) (current : String) : Bool :=
  z.used && Chain.authorize {z with used := false} &&
    decide (Publication.reconcile z.approved z.measured current = .recorded)

def inspect (j : Json) : Bool :=
  match j.getArr?.toOption.map Array.toList with
  | some [q,.str current] =>
    (Chain.parseRelease q).toOption.any fun z => recorded z current
  | _ => false

theorem read_only {z current} (ok : recorded z current = true) :
    z.used = true ∧ z.approved = z.measured ∧ current = z.approved.commitId ∧
    Chain.authorize {z with used := false} = true ∧
    ∀ raw, Wire.publication z raw = none := by
  obtain ⟨prior,found⟩ := Bool.and_eq_true_iff.mp ok
  obtain ⟨used,accepted⟩ := Bool.and_eq_true_iff.mp prior
  obtain ⟨same,actual⟩ := (Publication.recovery_read_only _ _ _).1.mp (of_decide_eq_true found)
  refine ⟨used,same,actual,accepted,?_⟩
  intro raw
  cases h : Wire.publication z raw with
  | none => rfl
  | some cmd =>
    have unused := (Wire.local_only h).2.2.2.2.2.1
    rw [used] at unused
    contradiction

theorem confirmed {j} (ok : inspect j = true) :
    ∃ item current z, j.getArr?.toOption.map Array.toList = some [item,.str current] ∧ (Chain.parseRelease item).toOption = some z ∧
      recorded z current = true ∧ z.used = true ∧ current = z.approved.commitId ∧
      ∀ raw, Wire.publication z raw = none := by
  unfold inspect at ok
  split at ok
  · rename_i item current parsed
    cases e : (Chain.parseRelease item).toOption with
    | none => simp [e] at ok
    | some z =>
      have good : recorded z current = true := by simpa [e] using ok
      obtain ⟨used,_,actual,_,deny⟩ := read_only good
      exact ⟨item,current,z,parsed,e,good,used,actual,deny⟩
  · contradiction

/-- No stored approval can create a second reserve continuation. -/
inductive State where
  | fresh
  | claimed (z : Chain.Release) (raw : String)
  | consumed
  deriving DecidableEq, Repr

inductive Op where
  | reserve (z : Chain.Release) (raw : String)
  | update (actual : String) (now : Nat)
  | crash
  | query
  deriving DecidableEq, Repr

def step : State → Op → State × Option String
  | .fresh,.reserve z raw =>
    if Wire.publication z raw = some (.publish raw) then (.claimed z raw,none)
    else (.fresh,none)
  | .claimed z _,.update actual now =>
    if z.now ≤ now ∧ now < z.approved.expiry then
      (.consumed,Publication.cas z.approved actual)
    else (.consumed,none)
  | .claimed ..,.crash => (.consumed,none)
  | s,_ => (s,none)

def trace : State → List Op → List String
  | _,[] => []
  | s,x::xs => (step s x).2.toList ++ trace (step s x).1 xs

theorem dead (xs) : trace .consumed xs = [] := by
  induction xs with
  | nil => rfl
  | cons op _ ih => cases op <;> simp [trace,step,ih]

theorem lost (z raw xs) : trace (.claimed z raw) (.crash :: xs) = [] := by
  simp [trace,step,dead]

theorem only_once (s xs) : (trace s xs).length ≤ 1 := by
  induction xs generalizing s with
  | nil => simp [trace]
  | cons op xs ih =>
    cases s with
    | consumed => simp [dead]
    | fresh =>
      cases op with
      | reserve z raw =>
        simp only [trace,step]
        split <;> simpa using ih _
      | _ => simpa [trace,step] using ih .fresh
    | claimed z raw =>
      cases op with
      | update actual now =>
        simp only [trace,step]
        split
        · cases Publication.cas z.approved actual <;> simp [dead]
        · simp [dead]
      | crash => simp [lost]
      | _ => simpa [trace,step] using ih (.claimed z raw)

def permits : State → Prop
  | .claimed z raw => Wire.publication z raw = some (.publish raw)
  | _ => True

theorem stable {s} (inv : permits s) (op) : permits (step s op).1 := by
  cases s with
  | fresh =>
    cases op with
    | reserve z raw =>
      simp only [step]
      split
      · assumption
      · trivial
    | _ => trivial
  | claimed z raw =>
    cases op with
    | update => simp only [step]; split <;> trivial
    | crash => trivial
    | _ => exact inv
  | consumed => cases op <;> trivial

theorem issue {s op id} (inv : permits s) (sent : (step s op).2 = some id) :
    ∃ z raw actual now, s = .claimed z raw ∧ op = .update actual now ∧
      Chain.authorize z = true ∧ z.approved = z.measured ∧ z.approved.ref = "refs/heads/main" ∧
      actual = z.approved.old ∧ id = z.approved.commitId ∧
      z.now ≤ now ∧ now < z.approved.expiry ∧ (step s op).1 = .consumed := by
  cases s with
  | consumed => cases op <;> contradiction
  | fresh =>
    cases op with
    | reserve => simp only [step] at sent; split at sent <;> contradiction
    | _ => contradiction
  | claimed z raw =>
    cases op with
    | update actual now =>
      obtain ⟨_,ok,agree,_,ref,_⟩ := Wire.local_only (show Wire.publication z raw = _ from inv)
      simp only [step] at sent ⊢
      split at sent
      · rename_i live
        simp only [Publication.cas] at sent
        split at sent
        · exact ⟨z,raw,actual,now,rfl,rfl,ok,agree,ref,by assumption,
            (Option.some.inj sent).symm,live.1,live.2,by simp [live]⟩
        · contradiction
      · contradiction
    | _ => contradiction

end AgentGuard.L1.Runtime.Owner.Settlement
