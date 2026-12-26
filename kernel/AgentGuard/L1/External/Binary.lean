import AgentGuard.L1.External.Effects

/-! Binding the actuator to a measured implementation. The compiler may
produce arbitrary bytes. A reject or a fault causes a stuttering step.
`finish` is a specification of the entry stub, not a proof of a loader. -/
namespace AgentGuard.L1.Runtime.External.Binary
open A64 AgentGuard.L1.Runtime.Owner AgentGuard.L1.Runtime.Owner.Machine

def finish (bin : List UInt8) (normal : Bool) (r : Regs) : Bool :=
  if bin = bytes ∧ normal = true then
    match run bin r with
    | some out => decide (out.regs 0 = 0)
    | none => false
  else false

theorem validated {bin : List UInt8} {r : Regs} {normal : Bool} :
    finish bin normal r = true ↔ bin = bytes ∧ normal = true ∧
    r 0 = r 1 ∧ r 2 = r 3 ∧ r 4 = r 5 ∧ r 6 = r 7 := by
  by_cases eq : bin = bytes
  · subst bin
    cases normal
    · simp [finish]
    · rw [← A64.exact]
      simp [finish,A64.accept,executes]
  · simp [finish,eq]

def select (bin : List UInt8) (normal : Bool) (s : Media) (c : Capture) (b : Bid) (f : Fault) :=
  finish bin normal (regs s c b (pair (check s c b) f))

theorem corresponds {bin normal s c b f} :
    select bin normal s c b f = true ↔
      bin = bytes ∧ normal = true ∧ wins s c b f = true := by
  by_cases eq : bin = bytes
  · subst bin
    cases normal <;> simp [select,finish,wins,actuator,executes]
  · simp [select,finish,eq]

theorem arbitrary_build {Source : Type} (compile : Source → List UInt8) (source : Source)
    {normal s c b f} (yes : select (compile source) normal s c b f = true) :
    compile source = bytes ∧ normal = true ∧ c.packet = b.request.wire ∧
    c.active = true ∧ s.cursor = b.sequence.toNat ∧
    cas s b.request b.command = some (advanced s b.request.connection b.reply) := by
  obtain ⟨eq,ok,win⟩ := corresponds.mp yes
  obtain ⟨_,seq,_,live,pass⟩ := fresh win
  exact ⟨eq,ok,(checked pass).2.1,live,seq,sound win⟩

/-- Neither a failed return nor an unmeasured executable can consume a slot. -/
theorem deny {bin : List UInt8} {normal} (bad : bin ≠ bytes ∨ normal = false) (s c b f) :
    select bin normal s c b f = false := by
  apply Bool.eq_false_iff.mpr
  intro good
  obtain ⟨eq,ok,_⟩ := corresponds.mp good
  rcases bad with bad|bad
  · exact bad eq
  · simp [bad] at ok

/-- Replace the compiled path by a previously proved external event, even
if the compiler or completion status changes at every invocation. -/
def mediated (bin : List UInt8) (normal : Bool) (s : Media) : Effects.Input → Media
  | .propose c b f =>
    if select bin normal s c b f then advanced s b.request.connection b.reply else s
  | e => Effects.applyStore s e

def filterEvent (bin : List UInt8) (normal : Bool) : Effects.Input → Effects.Input
  | .propose c b f =>
    if bin = bytes ∧ normal = true then .propose c b f else .rewriteDesktop ""
  | e => e

theorem refinement (bin normal s e) :
    mediated bin normal s e = Effects.applyStore s (filterEvent bin normal e) := by
  cases e with
  | propose c b f =>
    by_cases ok : bin = bytes ∧ normal = true
    · obtain ⟨rfl,rfl⟩ := ok
      simp [mediated,filterEvent,Effects.applyStore,corresponds]
    · have h : select bin normal s c b f = false :=
        Bool.eq_false_iff.mpr fun w => ok ⟨(corresponds.mp w).1,(corresponds.mp w).2.1⟩
      simp [mediated,h,filterEvent,ok,Effects.applyStore]
  | _ => rfl

/-- Non-vacuous positive and negative checks on the measured entry. The
constant 7 is supplied by the receiver, not by the proposal. Two matching
zero fields have no built-in authorization meaning. -/
theorem controls :
    finish bytes true (fun _ => 0) = true ∧
    finish bytes false (fun _ => 0) = false ∧
    finish bytes true (fun i => if i = 6 then 7 else 0) = false ∧
    finish bytes true (fun i => if i = 6 ∨ i = 7 then 7 else 0) = true := by
  decide +kernel

end AgentGuard.L1.Runtime.External.Binary
