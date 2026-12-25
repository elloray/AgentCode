import AgentGuard.L1.Closed

/-!
One authority is considered at a time: the ability to cause a raw mutation
of this store (also through a deputy). A normal call to the restricted
broker is *not* this authority. Nodes may stand for users or processes.
The inventory must include inherited, passed and indirect powers.
-/
namespace Mediation

abbrev Subject := Nat

structure Layout where
  roots : List Subject
  transfers : List (Subject × Subject)
  trusted : List Subject
  deriving Repr

inductive CanHold (g : Layout) : Subject → Prop where
  | root {a} : a ∈ g.roots → CanHold g a
  | copy {a b} : CanHold g a → (a,b) ∈ g.transfers → CanHold g b

def Confined (g : Layout) : Prop := ∀ a, CanHold g a → a ∈ g.trusted

/-- A certificate uses no reasoning about the rules or any particular log. -/
def Cut (g : Layout) (region : List Subject) : Prop :=
  (∀ a ∈ g.roots, a ∈ region) ∧
  (∀ e ∈ g.transfers, e.1 ∈ region → e.2 ∈ region) ∧
  (∀ a ∈ region, a ∈ g.trusted)

instance (g region) : Decidable (Cut g region) := by
  unfold Cut
  infer_instance

theorem inside {g region} (cert : Cut g region) {a} (p : CanHold g a) : a ∈ region := by
  induction p with
  | root key => exact cert.1 _ key
  | copy _ edge ih => exact cert.2.1 _ edge ih

theorem cut_sound {g region} (cert : Cut g region) : Confined g :=
  fun _ h => cert.2.2 _ (inside cert h)

/-- Enumerate sublists of the finite trusted inventory for a small reference
checker. Large deployments may directly supply a certificate instead. -/
def regions : List Subject → List (List Subject)
  | [] => [[]]
  | a :: xs => regions xs ++ (regions xs).map (a :: ·)

theorem filter_candidate (p : Subject → Bool) (xs : List Subject) :
    xs.filter p ∈ regions xs := by
  induction xs with
  | nil => simp [regions]
  | cons a xs ih =>
    rw [regions,List.mem_append,List.filter_cons]
    split
    · exact Or.inr (List.mem_map.mpr ⟨_,ih,rfl⟩)
    · exact Or.inl ih

def check (g : Layout) : Bool := (regions g.trusted).any fun r => decide (Cut g r)

theorem check_iff (g : Layout) : check g = true ↔ Confined g := by
  simp only [check,List.any_eq_true,decide_eq_true_eq]
  constructor
  · rintro ⟨r,_,ok⟩
    exact cut_sound ok
  · classical
    intro secure
    let has := fun a => decide (CanHold g a)
    have mem (a) : a ∈ g.trusted.filter has ↔ CanHold g a := by
      simp only [has,List.mem_filter,decide_eq_true_eq]
      exact ⟨And.right,fun p => ⟨secure _ p,p⟩⟩
    refine ⟨_,filter_candidate has g.trusted,?_,?_,?_⟩
    · exact fun a h => (mem a).mpr (.root h)
    · rintro ⟨a,b⟩ edge present
      exact (mem b).mpr (.copy ((mem a).mp present) edge)
    · exact fun a h => secure a ((mem a).mp h)

end Mediation
