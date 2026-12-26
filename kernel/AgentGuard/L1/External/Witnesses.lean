import AgentGuard.L1.External.Authority

/-! A separate obligation from transaction validity. Non-equivocation
across clones requires a durable honest voter over time, not merely one
correct check of today's request. One instance here is one immutable
(registration, global log position), never a client-selected session id. -/
namespace AgentGuard.L1.Runtime.External.Ballot

variable {α : Type}

def lock (xs : Nat → Option α) : Nat → Option α
  | 0 => none
  | n+1 => match lock xs n with
    | none => xs n
    | some a => some a

theorem persistent {xs : Nat → Option α} {i j : Nat} {x}
    (seen : lock xs i = some x) (le : i ≤ j) : lock xs j = some x := by
  induction le with
  | refl => exact seen
  | @step n _ ih => rw [lock,ih]

theorem single {xs : Nat → Option α} {i j : Nat} {x y}
    (a : lock xs i = some x) (b : lock xs j = some y) : x = y := by
  rcases Nat.le_total i j with le|le
  · exact Option.some.inj ((persistent a le).symm.trans b)
  · exact Option.some.inj (a.symm.trans (persistent b le))

/-- May omit, delay, reorder or replay real votes. No availability assumption. -/
def backed (messages : Nat → Option α) : Prop :=
  ∃ xs : Nat → Option α, ∀ i x, messages i = some x → ∃ j, lock xs j = some x

theorem consistent {lane : Nat → Option α} (auth : backed lane)
    {i j : Nat} {x y} (a : lane i = some x) (b : lane j = some y) : x = y := by
  obtain ⟨_,proof⟩ := auth
  obtain ⟨_,left⟩ := proof _ _ a
  obtain ⟨_,right⟩ := proof _ _ b
  exact single left right

theorem no_fork {left right : Nat → Option α} (fixed : backed left ∨ backed right)
    {i j : Nat} {x y}
    (a : left i = some x ∧ right i = some x)
    (b : left j = some y ∧ right j = some y) : x = y := by
  rcases fixed with stable|stable
  · exact consistent stable a.1 b.1
  · exact consistent stable a.2 b.2

/-- Two disagreeing validators cannot even choose different *legal*
proposals at one position if one durable witness keeps its lock. -/
theorem one_record {left right : Nat → Option Stamp} (fixed : backed left ∨ backed right)
    {i j s c b t d p}
    (first : actuator s c b (left i,right i) = true)
    (other : actuator t d p (left j,right j) = true) :
    stamp s c b = stamp t d p ∧ b = p ∧ c = d ∧
    AgentGuard.L1.Runtime.Owner.Machine.current s = AgentGuard.L1.Runtime.Owner.Machine.current t ∧
    s.row (s.cursor+1) = t.row (t.cursor+1) := by
  obtain ⟨_,_,_,l,r,_⟩ := handshake.mp first
  obtain ⟨_,_,_,l',r',_⟩ := handshake.mp other
  have eq := no_fork fixed (i:=i) (j:=j) ⟨l,r⟩ ⟨l',r'⟩
  obtain ⟨u,_,v,w,_,_,z⟩ := Stamp.mk.inj eq
  exact ⟨eq,z,u,v,w⟩

/-- If the surviving trusted lane changes, the two non-equivocating
stores can have opposite first votes. A rotating compromise can then
complete conflicting pairs. -/
def moving (n : Nat) : Option Bool := some (decide (n ≠ 0))
theorem moving_failure :
    (∀ i, moving i = lock (fun _ => some false) 1 ∨ moving i = lock (fun _ => some true) 1) ∧
    moving 0 = some false ∧ moving 1 = some true ∧ ¬ backed moving := by
  refine ⟨?_,rfl,rfl,?_⟩
  · intro i
    by_cases h : i = 0 <;> simp [h,moving,lock]
  · intro stable
    have h : false = true := consistent stable (i:=0) (j:=1) rfl rfl
    contradiction

/-- An old certificate alone gives neither recency nor permission to
serve new reads. The same bytes can be authentic before and after a revoke. -/
theorem stale_view :
    ¬ ∃ verify : List Nat → Bool, ∀ (trusted view : List Nat),
      view <+: trusted → (verify view = true ↔ trusted = view) := by
  rintro ⟨verify,h⟩
  have good := (h [0] [0] ⟨[],rfl⟩).mpr rfl
  have impossible := (h [0,1] [0] ⟨[1],rfl⟩).mp good
  contradiction

/-- Two legal but different first votes can force permanent refusal.
A quorum safety theorem is not a completion theorem. -/
theorem split_stalls :
    ∃ a b : Nat → Option Bool, backed a ∧ backed b ∧
      (∀ i, a i ≠ none ∧ b i ≠ none) ∧ ¬ ∃ i x, a i = some x ∧ b i = some x := by
  refine ⟨fun _ => some false,fun _ => some true,?_,?_,by simp,?_⟩
  · exact ⟨fun _ => some false,fun _ _ h => ⟨1,h⟩⟩
  · exact ⟨fun _ => some true,fun _ _ h => ⟨1,h⟩⟩
  · simp

/-- A direct write, if possible in even one safe state, rules out
preservation under arbitrary interference regardless of the checker. -/
theorem unmediated {σ : Type} (safe : σ → Prop)
    (allowed raw : σ → σ → Prop) (s t : σ)
    (start : safe s) (bypass : raw s t) (bad : ¬ safe t) :
    ¬ ∀ a b, safe a → (allowed a b ∨ raw a b) → safe b :=
  fun claimed => bad (claimed s t start (.inr bypass))

end AgentGuard.L1.Runtime.External.Ballot
