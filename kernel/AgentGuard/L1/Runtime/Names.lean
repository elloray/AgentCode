import AgentGuard.L1.Mediation.Physical

/-!
Logical identities admitted at import. The OS adapter must also use stable
handles, exclude symlinks/hard links and read back the same spelling. Here
we prove uniqueness for the declared ASCII case-insensitive equivalence.
-/
namespace AgentGuard.L1.Runtime.Names

def atom (s : String) : Bool :=
  !s.isEmpty && s.length ≤ 96 && (!s.startsWith "." || s == ".github") &&
  !s.endsWith "." && s.toList.all fun c => c.isAlphanum || c == '.' || c == '-' || c == '_'

def parts (k : String) : List String := (k.toList.splitOn '/').map String.ofList

def safe (k : String) : Bool :=
  let pieces := parts k
  !k.isEmpty && k.length ≤ 192 && pieces.length ≤ 12 && pieces.all atom

def branch (name : String) : Bool :=
  !name.isEmpty && name.length ≤ 64 && !name.startsWith "-" &&
    name.toList.all fun c => c.isLower || c.isDigit || c == '-' || c == '_'

def reserved (k : String) : Bool :=
  let x := k.toLower
  "migrations".toList.isPrefixOf x.toList || ".github/workflows".toList.isPrefixOf x.toList ||
    ["proxy/cargo.lock","agents.md","agent-protocol.md"].contains x

def accepted (keys branches : List String) : Bool :=
  decide (keys.map String.toLower).Nodup && keys.all safe && branches.all branch

theorem distinct {keys : List String} (ok : (keys.map String.toLower).Nodup)
    {x y : String} (a : x ∈ keys) (b : y ∈ keys) (alias : x.toLower = y.toLower) : x = y := by
  induction keys with
  | nil => contradiction
  | cons k ks ih =>
    rw [List.map_cons,List.nodup_cons] at ok
    rcases List.mem_cons.mp a with rfl|a₁
    · rcases List.mem_cons.mp b with rfl|b₁
      · rfl
      · exact (ok.1 (List.mem_map.mpr ⟨_,b₁,alias.symm⟩)).elim
    · rcases List.mem_cons.mp b with rfl|b₁
      · exact (ok.1 (List.mem_map.mpr ⟨_,a₁,alias⟩)).elim
      · exact ih ok.2 a₁ b₁

theorem no_path_alias {keys branches} (ok : accepted keys branches = true)
    {x y} (a : x ∈ keys) (b : y ∈ keys) (alias : x.toLower = y.toLower) : x = y := by
  simp only [accepted,Bool.and_eq_true,decide_eq_true_eq] at ok
  exact distinct ok.1.1 a b alias

theorem components {keys branches k} (ok : accepted keys branches = true) (mem : k ∈ keys) :
    ∀ x ∈ parts k, x ≠ "" ∧ x ≠ "." ∧ x ≠ ".." ∧
      ∀ c ∈ x.toList, (c.isAlphanum || c == '.' || c == '-' || c == '_') = true := by
  have good := List.all_eq_true.mp (Bool.and_eq_true_iff.mp
    (Bool.and_eq_true_iff.mp ok).1).2 k mem
  intro x part
  have each := List.all_eq_true.mp (Bool.and_eq_true_iff.mp good).2 x part
  refine ⟨?_,?_,?_,List.all_eq_true.mp (Bool.and_eq_true_iff.mp each).2⟩
  all_goals intro eq; subst x; revert each; decide +kernel

theorem same_reservation {x y : String} (same : x.toLower = y.toLower) :
    reserved x = reserved y := by simp [reserved,same]

theorem aliases_blocked :
    reserved "AgEnTs.Md" ∧ reserved "AGENT-protocol.md" ∧ reserved "PROXY/CARGO.LOCK" ∧
    reserved "Migrations/001.sql" ∧ reserved ".GitHub/WORKFLOWS/job.yml" ∧
    safe "../file" = false ∧ safe "two//parts" = false ∧ safe "Work.txt" = true ∧
    accepted ["a","A"] [] = false ∧ branch "Main" = false := by decide +kernel

end AgentGuard.L1.Runtime.Names
