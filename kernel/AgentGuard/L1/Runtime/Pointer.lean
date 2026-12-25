import AgentGuard.L1.Runtime.Attestation

/-! A reader captures CURRENT once and reads via that generation. The private
in-progress prefix is an input to the checker, never a public generation.
The owner checks the predecessor again under its exclusive lock before
the one physical replacement. Atomicity and durability of that primitive
are properties required of the deployment. -/
namespace AgentGuard.L1.Runtime.Pointer
open Host Workspace

structure Observation where
  context : Mount.Context
  expected : String
  current : String
  suffix : List Frame
  objects : List Object
  deriving DecidableEq, Repr

def parse (j : Json) : Except String Observation := do
  match (← j.getArr?).toList with
  | [ctx,.str expected,.str current,fs,after] =>
    return ⟨← Mount.parseContext ctx,expected,current,← Mount.chunk fs,← Mount.objects after⟩
  | _ => throw "invalid pointer observation"

def confirm (o : Observation) : Bool :=
  match Mount.compute o.context with
  | none => false
  | some a => Attestation.validDigest o.expected &&
    decide (o.current = o.expected ∧ o.suffix = a.frames ∧ o.objects = a.objects)

def accept (j : Json) : Bool :=
  match (parse j).toOption with
  | some o => confirm o
  | none => false

theorem confirmed {o} (ok : confirm o = true) :
    o.current = o.expected ∧
    ∃ a, Mount.compute o.context = some a ∧ o.suffix = a.frames ∧ o.objects = a.objects := by
  unfold confirm at ok
  split at ok
  · contradiction
  · rename_i a eq
    obtain ⟨head,done,after⟩ := of_decide_eq_true (Bool.and_eq_true_iff.mp ok).2
    exact ⟨head,a,eq,done,after⟩

theorem full_replay {o} (ok : confirm o = true) :
    ∃ s t, replay o.context.setup o.context.tape = some s ∧
      replay o.context.setup (o.context.tape ++ o.suffix) = some t ∧
      o.objects = snapshot o.context.setup t ∧
      validate o.context.setup s o.context.port o.suffix = some t ∧
      s.serial < t.serial ∧ ∀ p, validate o.context.setup t p o.suffix = none := by
  obtain ⟨_,a,decision,done,after⟩ := confirmed ok
  obtain ⟨s,t,before,_,path,same,valid,_⟩ := Mount.client_authority decision
  rw [done,after]
  exact ⟨s,t,before,path,same,valid,batch_no_replay before valid⟩

theorem short_prefix {o a tail} (go : Mount.compute o.context = some a)
    (part : a.frames = o.suffix ++ tail) (missing : tail ≠ []) : confirm o = false := by
  cases h : confirm o with
  | false => rfl
  | true =>
    obtain ⟨_,_,other,done,_⟩ := confirmed h
    obtain rfl := Option.some.inj (go.symm.trans other)
    have length := congrArg List.length part
    rw [done,List.length_append] at length
    have pos := List.length_pos_iff.mpr missing
    omega

def select (o : Observation) (prior : List Object) : List Object :=
  if confirm o then o.objects else prior

theorem only_old_or_complete {o a} (go : Mount.compute o.context = some a) (prior : List Object) :
    select o prior = prior ∨
      (o.current = o.expected ∧ o.suffix = a.frames ∧ select o prior = a.objects) := by
  unfold select
  split
  · rename_i h
    obtain ⟨same,_,other,done,after⟩ := confirmed h
    obtain rfl := Option.some.inj (go.symm.trans other)
    exact .inr ⟨same,done,after⟩
  · exact .inl rfl

theorem stale_parent {o} (other : o.current ≠ o.expected) : confirm o = false := by
  cases h : confirm o with
  | false => rfl
  | true => exact (other (confirmed h).1).elim

end AgentGuard.L1.Runtime.Pointer
