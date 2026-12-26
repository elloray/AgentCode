import AgentGuard.L1.Runtime.Owner

/-!
Darwin PROC_PIDLISTFDS observations at the isolated handoff. A type is a
necessary condition, not proof of the identity or contents of a pipe.
The sources and destinations of the allowed channels are set by the
measured launcher and still depend on the OS descriptor implementation.
-/
namespace AgentGuard.L1.Runtime.Owner.Handles

inductive Role where
  | owner | serve | editorControl | adapterControl | relay
  deriving DecidableEq, Repr

-- An observed pair holds an fd number and a Darwin proc_fdtype.
abbrev Row := Nat × Nat
abbrev Rows := List Row
def vnode := 1
def socket := 2
def pipe := 6
-- Outside the entire u32 range of proc_fdtype. Only the native identity
-- check may classify an open read-only /dev/urandom fd as this capability.
def entropy : Nat := 4294967296

def limits : Role → Nat × Nat
  | .owner | .serve => (0,0)
  | .editorControl => (1,0) -- owner summary
  | .adapterControl => (2,0) -- plus untrusted model telemetry
  | .relay => (4,2) -- two pipe pairs, loopback listener and owner connection

def standard (role : Role) (xs : Rows) : Prop :=
  ∃ a ∈ [vnode,pipe], ∃ b ∈ [vnode,pipe], ∃ c ∈ [vnode,pipe],
    xs.take 3 = [(0,a),(1,b),(2,c)] ∧
    ((role = .serve ∨ role = .relay) → a = pipe ∧ b = pipe)

instance (r xs) : Decidable (standard r xs) := by unfold standard; infer_instance

def extra (role : Role) (row : Row) : Prop :=
  2 < row.1 ∧ (row.2 = pipe ∨ row.2 = socket ∨ (role = .relay ∧ row.2 = entropy))
instance (r row) : Decidable (extra r row) := by unfold extra; infer_instance

def randomCount (xs : Rows) := ((xs.drop 3).map Prod.snd).count entropy

def valid (role : Role) (xs : Rows) : Prop :=
  standard role xs ∧ (xs.map Prod.fst).Nodup ∧ (∀ r ∈ xs.drop 3, extra role r) ∧
  (xs.drop 3).length = (limits role).1 + (limits role).2 + randomCount xs ∧
  randomCount xs ≤ (if role = .relay then 1 else 0) ∧
  ((xs.drop 3).map Prod.snd).count pipe = (limits role).1 ∧
  ((xs.drop 3).map Prod.snd).count socket = (limits role).2

instance (r xs) : Decidable (valid r xs) := by unfold valid; infer_instance

def parse (j : Json) : Except String (Role × Rows) := do
  let [.str tag,items] := (← j.getArr?).toList | throw "bad handle measurement"
  let role ← match tag with
    | "owner" => pure Role.owner
    | "serve" => pure Role.serve
    | "editor-control" => pure Role.editorControl
    | "adapter-control" => pure Role.adapterControl
    | "relay" => pure Role.relay
    | _ => throw "unregistered descriptor role"
  let rows ← (← items.getArr?).toList.mapM fun pair => do
    let [n,kind] := (← pair.getArr?).toList | throw "bad descriptor"
    return (← n.getNat?, ← kind.getNat?)
  return (role,rows)

def accept (j : Json) : Bool :=
  match (parse j).toOption with
  | some (r,rows) => decide (valid r rows)
  | none => false

theorem observed {j} (ok : accept j = true) :
    ∃ r rows, (parse j).toOption = some (r,rows) ∧ valid r rows := by
  unfold accept at ok
  split at ok
  · exact ⟨_,_,by assumption,of_decide_eq_true ok⟩
  · contradiction

theorem no_extra_files {role rows n kind} (ok : valid role rows)
    (member : (n,kind) ∈ rows) (extraFd : 2 < n) :
    kind ≠ vnode ∧ (kind = pipe ∨ kind = socket ∨ (role = .relay ∧ kind = entropy)) := by
  obtain ⟨⟨a,_,b,_,c,_,std,_⟩,_,all,_⟩ := ok
  rw [← List.take_append_drop 3 rows, List.mem_append, std] at member
  rcases member with head | rest
  · simp at head
    omega
  · have bound : kind = pipe ∨ kind = socket ∨ (role = .relay ∧ kind = entropy) := (all _ rest).2
    exact ⟨by rcases bound with rfl|rfl|⟨_,rfl⟩ <;> decide,bound⟩

theorem owner_only_stdio {role rows} (ok : valid role rows)
    (owner : role = .owner ∨ role = .serve) : rows.drop 3 = [] := by
  obtain ⟨n,bound,_⟩ := ok.2.2.2
  apply List.eq_nil_of_length_eq_zero
  rcases owner with rfl|rfl <;>
    change (rows.drop 3).length = 0 + 0 + randomCount rows at n <;>
    change randomCount rows ≤ 0 at bound <;> omega

theorem relay_exact {rows} (ok : valid .relay rows) :
    (rows.drop 3).length = 6 + randomCount rows ∧ randomCount rows ≤ 1 ∧
    ((rows.drop 3).map Prod.snd).count pipe = 4 ∧
    ((rows.drop 3).map Prod.snd).count socket = 2 := ok.2.2.2

theorem refuse_hidden : ¬valid .serve [(0,6),(1,6),(2,1),(3,1)] ∧
    ¬valid .editorControl [(0,1),(1,6),(2,1),(3,2)] ∧
    ¬valid .adapterControl [(0,1),(1,6),(2,1),(3,6),(3,6)] ∧
    ¬valid .relay [(0,6),(1,6),(2,1),(3,1),(5,6),(6,6),(7,6),(8,6),(9,2),(10,2)] ∧
    valid .relay [(0,6),(1,6),(2,1),(3,entropy),(5,6),(6,6),(7,6),(8,6),(9,2),(10,2)] := by
  decide +kernel

end AgentGuard.L1.Runtime.Owner.Handles
