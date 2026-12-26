import AgentGuard.L1.External.Binary
import AgentGuard.L1.External.Witnesses

/-! Conservative graph of *control*, including retained authority and deputies.
Control of the whole workstation and either entire validator domain is
allowed. A data request is not an edge. A route that can bypass checking,
including administrative reset of a component, IS an edge. -/
namespace AgentGuard.L1.Runtime.External.Control
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine
open Mediation Mediation.Gateway Host

inductive Asset where
  | actuator | registry | publication | operator | observer
  | policy | restore | startup | disclosure | platform | receiverAdmin
  deriving DecidableEq, Repr

inductive Role where
  | desktop | localAdmin | replica | guest | network
  | sync | automation | ci | backup | helpdesk
  | builder (lane : Bool)
  | voter (lane : Bool)
  | critical (resource : Asset)
  deriving DecidableEq, Repr

def exposed (bad : Bool) : Role → Bool
  | .builder b | .voter b => decide (bad = b)
  | .critical _ => false
  | _ => true

abbrev Edges := List (Role × Role)

def cut (bad : Bool) (edges : Edges) : Bool :=
  edges.all fun pair => !(exposed bad pair.1) || exposed bad pair.2

def certified (edges : Edges) := cut false edges && cut true edges

/-- This is where measured capabilities must be related to all actual
privilege transfers: role changes, input-to-control deputies, saved sessions,
release signing, backups and recovery operators. No network liveness. -/
structure Coverage {α : Type} (m : Topology.Dynamics α) (bad : Bool) (edges : Edges) where
  role : Nat → α → Role
  root : ∀ n a, m.root .control n a → exposed bad (role n a) = true
  step : ∀ n a b, m.edge .control n a b →
    role n a = role (n+1) b ∨ (role n a,role (n+1) b) ∈ edges

variable {α : Type} {m : Topology.Dynamics α} {bad : Bool} {edges : Edges}

theorem projected (c : Coverage m bad edges) (ok : certified edges = true)
    {n a} (held : Topology.Holds m .control n a) : exposed bad (c.role n a) = true := by
  have barrier : cut bad edges = true := by
    obtain ⟨first,last⟩ := Bool.and_eq_true_iff.mp ok
    cases bad <;> assumption
  induction held with
  | start h => exact c.root _ _ h
  | next _ edge ih =>
    rcases c.step _ _ _ edge with same|listed
    · rw [← same]; exact ih
    · have h := List.all_eq_true.mp barrier _ listed
      simpa [ih] using h

def owned (c : Coverage m bad edges) (r : Role) : Prop :=
  ∃ n a, c.role n a = r ∧ Topology.Holds m .control n a

theorem protected_asset (c : Coverage m bad edges) (ok : certified edges = true)
    (x : Asset) : ¬ owned c (.critical x) := by
  rintro ⟨_,_,role,held⟩
  have h := projected c ok held
  rw [role] at h
  contradiction

theorem surviving_voter (c : Coverage m bad edges) (ok : certified edges = true) :
    ¬ owned c (.voter (!bad)) := by
  rintro ⟨_,_,role,held⟩
  have h := projected c ok held
  rw [role] at h
  cases bad <;> contradiction

/-- Authentication, correctness of the surviving chain and absence of
unlisted causes of a wrong vote are explicit obligations. The descriptor
alone does not establish those facts. The faulty lane may return anything. -/
theorem one_correct (c : Coverage m bad edges) (ok : certified edges = true)
    (votes : Bool → Option Stamp) (ref : Option Stamp)
    (wrong : ∀ b, votes b ≠ ref → owned c (.voter b)) :
    ∃ f, (votes false,votes true) = pair ref f := by
  have honest : votes (!bad) = ref := by
    apply Classical.byContradiction
    intro fail
    exact surviving_voter c ok (wrong _ fail)
  cases bad
  · exact ⟨.left (votes false),Prod.ext rfl honest⟩
  · exact ⟨.right (votes true),Prod.ext honest rfl⟩

/-- The only two classes of causes in the assumed complete interface:
direct control of a critical component, or an observed measured decision.
The graph rules out the former. The latter refines the real page machine. -/
theorem closed_effect (c : Coverage m bad edges) (ok : certified edges = true)
    {s : Media} {cap : Capture} {b : Bid} {normal : Bool} {bin : List UInt8}
    (votes : Bool → Option Stamp)
    (wrong : ∀ i, votes i ≠ check s cap b → owned c (.voter i))
    (allCauses : (∃ x, owned c (.critical x)) ∨
      Binary.finish bin normal (regs s cap b (votes false,votes true)) = true) :
    bin = A64.bytes ∧ normal = true ∧ cap.packet = b.request.wire ∧
    cap.active = true ∧ s.cursor = b.sequence.toNat ∧
    cas s b.request b.command = some (advanced s b.request.connection b.reply) := by
  obtain ⟨f,same⟩ := one_correct c ok votes (check s cap b) wrong
  rcases allCauses with ⟨x,raw⟩|issued
  · exact False.elim (protected_asset c ok x raw)
  · rw [same] at issued
    exact Binary.arbitrary_build (fun v : List UInt8 => v) bin
      (s:=s) (c:=cap) (b:=b) (f:=f) (normal:=normal) issued

theorem no_fork (c : Coverage m bad edges) (ok : certified edges = true)
    (votes : Bool → Nat → Option Stamp)
    (unstable : ∀ i, ¬ Ballot.backed (votes i) → owned c (.voter i))
    {n l x y} (first : votes false n = some x ∧ votes true n = some x)
    (other : votes false l = some y ∧ votes true l = some y) : x = y := by
  have stable : Ballot.backed (votes (!bad)) := by
    apply Classical.byContradiction
    intro lost
    exact surviving_voter c ok (unstable _ lost)
  apply Ballot.no_fork _ first other
  cases bad
  · exact .inr stable
  · exact .inl stable

/-- This specimen has only unauthorised local powers on the desktop.
Inputs to a validator are data only. Control of a validator includes its
build system. A common authority root is trusted and visible, not hidden. -/
def specimen : Edges :=
  [(.desktop,.localAdmin),(.localAdmin,.replica),(.replica,.guest),(.network,.desktop),
   (.guest,.network),(.builder false,.voter false),(.builder true,.voter true),
   (.critical .startup,.critical .policy),(.critical .startup,.critical .actuator),
   (.critical .restore,.critical .registry),(.critical .operator,.critical .publication)]

theorem controls :
    certified specimen = true ∧
    certified ((.localAdmin,.critical .restore)::specimen) = false ∧
    certified ((.desktop,.critical .operator)::specimen) = false ∧
    certified ((.builder false,.voter true)::specimen) = false ∧
    certified ((.voter true,.critical .actuator)::specimen) = false ∧
    certified ((.guest,.critical .observer)::specimen) = false ∧
    certified ((.network,.critical .startup)::specimen) = false := by decide +kernel

end AgentGuard.L1.Runtime.External.Control
