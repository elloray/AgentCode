import AgentGuard.L1.Machine

namespace AgentGuard.L1

/-! An implementation may take private steps, but every externally visible operation
must coincide with one successful dispatch. Observations must be taken before the action.
The model does not assume the runtime's actions are legal. That is a conclusion.
Mapping real I/O to requests and events is a separate proof obligation. -/
open AgentGuard.Protocol
namespace Monitor

def emitted : Op → Option Request
  | .dispatch t now => some (t.fresh now).req
  | _ => none

structure Host (W : Type) where
  boots : W → Prop
  step : W → Option Request → W → Prop
  observe : W → List Event

inductive Host.Possible {W : Type} (h : Host W) : W → Prop where
  | boot {w} : h.boots w → h.Possible w
  | move {w w' out} : h.Possible w → h.step w out w' → h.Possible w'

structure Refines {W : Type} (h : Host W) (rs : List Rule) where
  view : W → State
  init : ∀ w, h.boots w → view w = initial rs
  observations : ∀ w, h.Possible w → h.observe w = events (view w).journal
  simulate : ∀ w out w', h.Possible w → h.step w out w' →
    (out = none ∧ view w' = view w) ∨
    ∃ op, emitted op = out ∧ advance rs (view w) op = some (view w')

theorem simulate_prefix {W : Type} {h : Host W} {rs w} (m : Refines h rs)
    (executed : h.Possible w) : Reach rs (m.view w) := by
  induction executed with
  | boot init => rw [m.init _ init]; exact .start
  | move path next ih =>
    rcases m.simulate _ _ _ path next with ⟨_,stay⟩ | ⟨op,_,step⟩
    · rw [stay]; exact ih
    · exact .tick op ih step

theorem observed_effect {W : Type} {h : Host W} {rs w a w'} (m : Refines h rs)
    (path : h.Possible w) (effect : h.step w (some a) w') :
    userCall a.call = true ∧ allowed rs (h.observe w) a.call = true := by
  rcases m.simulate _ _ _ path effect with ⟨noop,_⟩ | ⟨op,out,step⟩
  · contradiction
  cases op <;> simp only [emitted,Option.some.injEq] at out
  all_goals try contradiction
  subst a
  rw [m.observations _ path]
  have yes := dispatch_evidence (simulate_prefix m path) step
  exact ⟨yes.2.2.2.1,yes.2.2.2.2.1⟩

def referenceHost (rs : List Rule) : Host State :=
  { boots := fun s => s = initial rs
    step := fun s out s' => ∃ op, emitted op = out ∧ advance rs s op = some s'
    observe := fun s => events s.journal }

def reference_refines (rs : List Rule) : Refines (referenceHost rs) rs :=
  ⟨id,fun _ boot => boot,fun _ _ => rfl,fun _ _ _ _ moved => Or.inr moved⟩

/-- False observations cannot be repaired inside a judge which never sees the missing fact.
The final semantic link must be proved per adapter and domain. -/
theorem transfer_effect {W : Type} {h : Host W} {rs w a w'} (m : Refines h rs)
    (target : W → Request → Prop)
    (adequate : ∀ u c, h.Possible u → userCall c.call = true →
      allowed rs (h.observe u) c.call = true → target u c)
    (path : h.Possible w) (effect : h.step w (some a) w') : target w a := by
  have yes := observed_effect m path effect
  exact adequate w a path yes.1 yes.2

end Monitor

end AgentGuard.L1
