import AgentGuard.L1.External.Program
import AgentGuard.L1.External.Router

/-!
The serialized validator builds a two-row projection. Substituting it for
the unique live media must preserve the primitive, including earlier unobserved
rows, exact command and the one-use reply. Hash equality alone is absent
from the correspondence relation.
-/
namespace AgentGuard.L1.Runtime.External.Refinement
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner AgentGuard.L1.Runtime.Owner.Machine
open AgentGuard.L1.Runtime.External.Protocol Control

def represents (s : Media) (x : CaptureFrame) : Prop :=
  s.cursor = x.position ∧ current s = x.old ∧ s.row (s.cursor + 1) = x.prepared ∧
  s.live = some (x.peer,x.port) ∧ s.pending = none

theorem ready_iff {s x} (h : represents s x) (q : Gate.Request) :
    ready s q ↔ ready (disk x) q := by
  obtain ⟨index,old,next,connection,pending⟩ := h
  obtain ⟨a,b,c,d,e⟩ := projection x
  unfold ready
  rw [old,next,connection,pending,index,a,c,b,d,e]

theorem primitive {s x} (h : represents s x) (q : Gate.Request) (command peer reply : String)
    (ok : cas (disk x) q command = some (advanced (disk x) peer reply)) :
    cas s q command = some (advanced s peer reply) := by
  obtain ⟨readyD,_,out,_,_,_,same,decoded⟩ := cas_only ok
  have payload := congrArg Media.pending same
  have agree : (peer,reply) = (q.connection,out) := Option.some.inj payload
  obtain ⟨rfl,rfl⟩ := Prod.mk.inj agree
  have cursor : s.cursor = (disk x).cursor := h.1.trans (projection x).2.2.1.symm
  simp only [cas,decoded,bind,Option.bind_some] at ok ⊢
  simp only [ready_iff h,cursor]
  split at ok
  · rename_i chosen
    exact ite_eq_left chosen
  · contradiction

/-- A correct A vote on the stored string alone suffices when B is
arbitrary. The next theorem permits the converse without trusting the
Rust source or the Lean compiler unconditionally. -/
theorem lane_a {s raw x} (h : represents s x) (p : Protocol.parse raw = some x)
    (vote : Router.evaluate "vote" raw = "A " ++ raw) :
    ∃ b, proposal x = some b ∧ verified x b ∧
      cas s b.request x.instruction = some (advanced s x.peer b.reply) := by
  obtain ⟨_,yes⟩ := exact_answer vote
  obtain ⟨y,b,parsed,offered,v,_,_,commit⟩ := voted yes
  cases Option.some.inj (parsed.symm.trans p)
  exact ⟨b,offered,v,primitive h _ _ _ _ commit⟩

theorem durable_selection {α : Type} {m : Topology.Dynamics α} {bad es}
    (c : Coverage m bad es) (ok : certified es = true)
    {s : Media} {cap : Capture} {b : Bid} {normal : Bool} {bin : List UInt8}
    (votes : Bool → Option Stamp)
    (wrong : ∀ i, votes i ≠ check s cap b → owned c (.voter i))
    {prior : List Stamp} {path}
    (part : path <+: Program.slot)
    (guarded : Program.Op.guardPair ∈ path →
      (∃ x, owned c (.critical x)) ∨
      Permit.allow bin normal (regs s cap b (votes false,votes true)) = true)
    (visible : Journal.inspect (path.foldl (Program.apply (stamp s cap b)) (Journal.same prior)) =
      some (prior ++ [stamp s cap b])) :
    bin = Permit.image ∧ normal = true ∧ cap.handle ≠ 0 ∧ cap.packet = b.request.wire ∧
    cap.active = true ∧ s.cursor = b.sequence.toNat ∧
    cas s b.request b.command = some (advanced s b.request.connection b.reply) := by
  obtain ⟨rest,eq⟩ := Program.visible part visible
  exact DeviceStep.issued c ok votes wrong (guarded (by simp [eq]))

end AgentGuard.L1.Runtime.External.Refinement
