import AgentGuard.L1.Mediation.Accounting

/-!
Input adversary for the multi-resource specification. Every client can
supply any typed request (including fabricated approvals and identity),
attempt to transfer raw access to any principal, or try to install an
arbitrary replacement state. The raw capability is deliberately powerful:
its recipient could alter every asset and the monitor simultaneously.
The console has a separate authenticated, non-client route.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
namespace Isolated

inductive Payload where
  | request (body : Input)
  | transfer (destination : Subject)
  | replace (arbitrary : Box)

inductive Inlet where
  | port (n : Nat) (msg : Payload) (now : Nat)
  | console (branch : String) (now : Nat)
  | idle

structure Node where
  gate : Box
  keys : List Subject

def powerOn (b : Volume) : Node := ⟨start b,[0]⟩

def decode : Inlet → Option (Input × Nat)
  | .console branch t => some (.operator branch,t)
  | .port n (.request (.client _ cmd)) t => some (.client (n+1) cmd,t)
  | .port _ (.request .test) t => some (.test,t)
  | .port _ (.request .stop) t => some (.stop,t)
  | _ => none

def serve (s : Node) (i : Inlet) : Node :=
  match i with
  | .port n (.replace arbitrary) _ =>
      if n+1 ∈ s.keys then {s with gate := arbitrary} else s
  | .port n (.transfer dst) _ =>
      if n+1 ∈ s.keys then {s with keys := dst::s.keys} else s
  | _ =>
    match decode i with
    | none => s
    | some (a,t) => {s with gate := attempt s.gate a t}

def run (b : Volume) (xs : List Inlet) : Node := xs.foldl serve (powerOn b)

def mapped (s : Box) (i : Inlet) : Box :=
  match decode i with
  | none => s
  | some (a,t) => attempt s a t

theorem single {s : Node} (privateSlots : s.keys = [0]) (i : Inlet) :
    (serve s i).keys = [0] ∧ (serve s i).gate = mapped s.gate i := by
  cases i with
  | port p msg now =>
    cases msg with
    | request a => cases a <;> exact ⟨privateSlots,rfl⟩
    | _ => simp [serve,privateSlots,mapped,decode]
  | _ => exact ⟨privateSlots,rfl⟩

/-- No client honesty, scheduling, termination or recorded-log premise. -/
theorem isolation (b : Volume) (xs : List Inlet) :
    (run b xs).keys = [0] ∧
    (run b xs).gate = batch (start b) (xs.filterMap decode) := by
  have aux (s : Node) (secure : s.keys = [0]) (ys : List Inlet) :
      (ys.foldl serve s).keys = [0] ∧
      (ys.foldl serve s).gate = batch s.gate (ys.filterMap decode) := by
    induction ys generalizing s with
    | nil => exact ⟨secure,rfl⟩
    | cons i rest ih =>
      obtain ⟨keys,g⟩ := single secure i
      obtain ⟨final,result⟩ := ih (serve s i) keys
      refine ⟨final,?_⟩
      simp only [List.foldl_cons,List.filterMap_cons,result,g,mapped]
      cases decode i <;> rfl
  exact aux (powerOn b) rfl xs

theorem reachable (b : Volume) (xs : List Inlet) : Possible b (run b xs).gate := by
  rw [(isolation b xs).2]
  exact batch_reachable .start _

theorem mediated (b : Volume) (xs : List Inlet) (i : Inlet) :
    let s := run b xs
    let t := serve s i
    t.gate = s.gate ∨ ∃ a ts, decode i = some (a,ts) ∧ commit s.gate a ts = some t.gate ∧
        Project.Intent.Permitted (history s.gate.monitor) (describe ts a) := by
  intro s t
  have eq : t.gate = mapped s.gate i := (single (isolation b xs).1 i).2
  rw [eq]
  unfold mapped
  cases ev : decode i with
  | none => exact Or.inl rfl
  | some pair =>
    obtain ⟨a,ts⟩ := pair
    cases ok : commit s.gate a ts with
    | none => exact Or.inl (by simp [attempt,ok])
    | some u =>
      refine Or.inr ⟨a,ts,rfl,?_,permitted (reachable b xs) ok⟩
      simp [attempt,ok]

theorem integrity (b : Volume) (xs : List Inlet) :
    let t := (run b xs).gate.items
    (∀ o, Project.Intent.protectedPath (some (.str o)) → t.files o = b o) ∧
    count t ≤ 100 ∧
    ∀ br, t.pushes.countP (forces br) ≤ t.approvals.countP (grants br) := by
  have r := reachable b xs
  exact ⟨constant r,budget r,approvals r⟩

theorem client_id {i p c ts} (ok : decode i = some (.client p c,ts)) :
    ∃ n k, i = .port n (.request (.client k c)) ts ∧ p = n+1 := by
  cases i with
  | port n msg now =>
    cases msg with
    | request a =>
      cases a <;> simp [decode] at ok
      rcases ok with ⟨⟨rfl,rfl⟩,rfl⟩
      exact ⟨_,_,rfl,rfl⟩
    | _ => simp [decode] at ok
  | _ => simp [decode] at ok

end Isolated
end Gateway

namespace Gateway
namespace Isolated
def credited (branch : String) : Inlet → Bool
  | .console b _ => b == branch
  | _ => false

theorem issuer {i b ts} (ok : decode i = some (.operator b,ts)) : i = .console b ts := by
  cases i with
  | port p msg now =>
    cases msg with
    | request a => cases a <;> simp [decode] at ok
    | _ => simp [decode] at ok
  | _ => simp_all [decode]

theorem signed {s : Node} (priv : s.keys = [0]) (i : Inlet) (br : String) :
    (serve s i).gate.items.approvals.countP (grants br) ≤
      s.gate.items.approvals.countP (grants br) + (if credited br i then 1 else 0) := by
  rw [(single priv i).2]
  unfold mapped
  cases whereFrom : decode i with
  | none => exact Nat.le_add_right _ _
  | some pair =>
    obtain ⟨a,ts⟩ := pair
    simp only [attempt]
    cases ok : commit s.gate a ts with
    | none => exact Nat.le_add_right _ _
    | some v =>
      simp only [Option.getD_some,(committed ok).2.2]
      cases a with
      | operator b =>
        obtain rfl := issuer whereFrom
        simp [applyIO,List.countP_cons,grants,credited]
      | client _ c => cases c <;> exact Nat.le_add_right _ _
      | _ => exact Nat.le_add_right _ _

/-- Count actual publication effects against the separate console input,
not the monitor's own account of endorsements. -/
theorem console_bound (b : Volume) (xs : List Inlet) (branch : String) :
    (run b xs).gate.items.pushes.countP (forces branch) ≤ xs.countP (credited branch) := by
  apply Nat.le_trans ((integrity b xs).2.2 branch)
  rw [← List.reverse_reverse xs]
  generalize xs.reverse = zs
  induction zs with
  | nil => exact Nat.le_refl 0
  | cons i ys ih =>
    rw [List.reverse_cons]
    have step := signed (isolation b ys.reverse).1 i branch
    rw [List.countP_append,List.countP_cons,List.countP_nil]
    have eq : run b (ys.reverse ++ [i]) = serve (run b ys.reverse) i := by simp [run]
    rw [eq]
    omega

theorem client_alone (b : Volume) (xs : List (Nat × Payload × Nat)) (branch : String) :
    let ds := xs.map fun x => Inlet.port x.1 x.2.1 x.2.2
    (run b ds).gate.items.pushes.countP (forces branch) = 0 := by
  intro ds
  have bound := console_bound b ds branch
  have no : ds.countP (credited branch) = 0 := by
    clear bound
    unfold ds
    induction xs with
    | nil => rfl
    | cons hd tl ih => simp only [List.map_cons,List.countP_cons,credited,ih]; rfl
  omega

end Isolated

end Gateway

end Mediation
