import AgentGuard.L1.Semantics

/-! A keyed queue of live authorizations projects onto independent per-key
histories. The implementation uses one mixed list and a recursive search.
The specification uses a cut at the latest invalidation and list deletion. -/
namespace AgentGuard.L1.Spec
open AgentGuard.Protocol

theorem usable_eq (ttl now : Nat) :
    usable ttl now = fun t => isFresh (some ttl) t now := by
  funext t
  apply Bool.eq_iff_iff.mpr
  simp [usable,isFresh]
  omega

theorem recent_cons (reset : Event → Bool) (e : Event) (h : List Event) :
    recent reset (e::h) = if reset e then [] else e :: recent reset h := by
  cases he : reset e <;> simp [recent,he]

theorem tokens_cons (give spend reset : Event → Bool) (life : Nat) (e : Event) (h : List Event) :
    tokens give spend reset life (e::h) =
    if reset e then [] else change give spend life e (tokens give spend reset life h) := by
  unfold tokens
  rw [recent_cons]
  cases reset e <;> rfl

theorem remove_fresh (ttl now : Nat) (xs : List Nat) :
    removeOneFreshTs ttl now xs = xs.eraseP (usable ttl now) := by
  rw [usable_eq]
  induction xs with
  | nil => rfl
  | cons t xs ih =>
    cases a : isFresh (some ttl) t now <;> simp [removeOneFreshTs,a,ih]

theorem plain_tokens (t n : Pattern) (r : Option Pattern) (ttl : Nat) (h : List Event) :
    specSinceTimedBag t n r ttl h =
      tokens (matchesEvent n) (matchesEvent t) (isUnboundInvalid r) ttl h := by
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specSinceTimedBag,tokens_cons,ih]
    simp only [stepTimedTsBag,change,remove_fresh]

def stamps (v : Val) (bag : List (Val × Nat)) :=
  (bag.filter (fun p => p.1 == v)).map Prod.snd

theorem stamp_mem (v : Val) (t : Nat) (bag : List (Val × Nat)) :
    t ∈ stamps v bag ↔ (v,t) ∈ bag := by
  simp [stamps,List.mem_map,Prod.exists,and_assoc,and_left_comm]

theorem stamp_cons (v w : Val) (t : Nat) (xs : List (Val × Nat)) :
    stamps v ((w,t)::xs) = if w = v then t :: stamps v xs else stamps v xs := by
  by_cases a : w = v <;> simp [stamps,a]

theorem stamp_remove (v w : Val) (xs : List (Val × Nat)) :
    stamps v (removeValTs w xs) = if w = v then [] else stamps v xs := by
  induction xs with
  | nil => simp [stamps,removeValTs]
  | cons x xs ih =>
    obtain ⟨u,t⟩ := x
    unfold removeValTs at *
    by_cases a : u = w <;> by_cases b : w = v <;> by_cases c : u = v <;>
      simp_all [stamp_cons]

theorem stamp_spend (ttl now : Nat) (v w : Val) (xs : List (Val × Nat)) :
    stamps v (removeOneFreshValTs ttl now w xs) =
      if w = v then (stamps v xs).eraseP (usable ttl now) else stamps v xs := by
  rw [usable_eq]
  induction xs with
  | nil => simp [removeOneFreshValTs,stamps]
  | cons x xs ih =>
    obtain ⟨u,t⟩ := x
    rw [removeOneFreshValTs,stamp_cons]
    by_cases a : u = w <;> by_cases b : w = v <;> by_cases c : u = v <;>
      cases d : isFresh (some ttl) t now <;> simp_all [stamp_cons]

private def revoke (rev : Option Pattern) (b : Binding) (e : Event) (xs : List (Val × Nat)) :=
  if isUnboundInvalid rev e then
    match b.invalidateField with
    | none => []
    | some field => match e.get field with
      | none => xs
      | some w => removeValTs w xs
  else xs

private def issue (n : Pattern) (rev : Option Pattern) (b : Binding) (e : Event) (xs : List (Val × Nat)) :=
  if matchesEvent n e then
    match e.get b.earlierField with
    | some w => if isBoundInvalid rev b w e then xs else (w,e.ts)::xs
    | none => xs
  else xs

private def debit (t : Pattern) (rev : Option Pattern) (b : Binding) (ttl : Nat) (e : Event)
    (xs : List (Val × Nat)) :=
  if matchesEvent t e then
    match b.getTarget e.call with
    | some w => if isBoundInvalid rev b w e then xs else removeOneFreshValTs ttl e.ts w xs
    | none => xs
  else xs

private theorem factor (t n : Pattern) (b : Binding) (rev : Option Pattern) (ttl : Nat)
    (xs : List (Val × Nat)) (e : Event) :
    stepTimedValTsBag t n b rev ttl xs e =
      debit t rev b ttl e (issue n rev b e (revoke rev b e xs)) := by
  cases rev with
  | none => simp [stepTimedValTsBag,debit,issue,revoke,isBoundInvalid,isUnboundInvalid]; rfl
  | some inv =>
    cases m : matchesEvent inv e
    · simp [stepTimedValTsBag,debit,issue,revoke,isUnboundInvalid,m]; rfl
    · cases k : b.invalidateField
      · cases x : e.get b.earlierField <;> cases y : b.getTarget e.call <;>
          simp [stepTimedValTsBag,debit,issue,revoke,isUnboundInvalid,m,isBoundInvalid,k,x,y]
      · rename_i f
        cases z : e.get f <;> simp [stepTimedValTsBag,debit,issue,revoke,isUnboundInvalid,m,k,z] <;> rfl

private theorem stamp_revoke (v : Val) (r : Option Pattern) (b : Binding) (e : Event)
    (xs : List (Val × Nat)) :
    stamps v (revoke r b e xs) = if isBoundInvalid r b v e then [] else stamps v xs := by
  cases r with
  | none => rfl
  | some inv =>
    cases m : matchesEvent inv e
    · simp [isBoundInvalid,revoke,isUnboundInvalid,m]
    · cases k : b.invalidateField with
      | none => simp [isBoundInvalid,revoke,isUnboundInvalid,m,k,stamps]
      | some f =>
        cases h : e.get f <;> simp [isBoundInvalid,revoke,isUnboundInvalid,m,k,h,stamp_remove]

private theorem stamp_issue (v : Val) (n : Pattern) (r : Option Pattern) (b : Binding) (e : Event)
    (xs : List (Val × Nat)) :
    stamps v (issue n r b e xs) =
      if isBoundInvalid r b v e then stamps v xs
      else if isBoundWitness n b v e then e.ts :: stamps v xs else stamps v xs := by
  cases x : e.get b.earlierField with
  | none => simp [issue,x,isBoundWitness]
  | some w =>
    by_cases a : w = v <;> cases m : matchesEvent n e <;> cases d : isBoundInvalid r b w e <;>
      simp_all [issue,stamp_cons,isBoundWitness]

private theorem stamp_debit (v : Val) (t : Pattern) (r : Option Pattern) (b : Binding) (ttl : Nat)
    (e : Event) (xs : List (Val × Nat)) :
    stamps v (debit t r b ttl e xs) =
      if isBoundInvalid r b v e then stamps v xs
      else if isBoundConsume t b v e then (stamps v xs).eraseP (usable ttl e.ts) else stamps v xs := by
  cases x : b.getTarget e.call with
  | none => simp [debit,x,isBoundConsume]
  | some w =>
    by_cases a : w = v <;> cases m : matchesEvent t e <;> cases d : isBoundInvalid r b w e <;>
      simp_all [debit,stamp_spend,isBoundConsume]

theorem keyed_tokens (t n : Pattern) (b : Binding) (r : Option Pattern) (ttl : Nat)
    (h : List Event) (v : Val) :
    stamps v (specSinceBoundTimedBag t n b r ttl h) =
      tokens (isBoundWitness n b v) (isBoundConsume t b v) (isBoundInvalid r b v) ttl h := by
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specSinceBoundTimedBag,tokens_cons,factor,stamp_debit,stamp_issue,stamp_revoke,ih]
    cases isBoundInvalid r b v e <;> rfl

end AgentGuard.L1.Spec
