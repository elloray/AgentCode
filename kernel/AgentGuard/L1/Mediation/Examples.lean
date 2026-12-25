import AgentGuard.L1.Mediation.Evidence

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

def attempt (g : Layout) (w : World) (a : Action) : World := (step g w a).getD w

/-- Failed attempts leave the world intact. They can occur arbitrarily often. -/
theorem attempt_safe {g b h w} (r : Mediation.Run g b h w) (a : Action) :
    ∃ h', Mediation.Run g b h' (attempt g w a) := by
  cases eq : step g w a with
  | none => exact ⟨_,by simpa [attempt,eq] using r⟩
  | some v => exact ⟨_,by simpa [attempt,eq] using Mediation.Run.next r eq⟩

theorem all_inputs {g b h w} (r : Mediation.Run g b h w) (xs : List Action) :
    ∃ h', Mediation.Run g b h' (xs.foldl (attempt g) w) := by
  induction xs generalizing h w with
  | nil => exact ⟨h,r⟩
  | cons a xs ih =>
    obtain ⟨_,path⟩ := attempt_safe r a
    exact ih path

/-- Adaptive strategies need no restriction on what they know or request. -/
def play (g : Layout) (b : Disk) (agent : Nat → World → Action) : Nat → World
  | 0 => boot g b
  | i+1 => let w := play g b agent i; attempt g w (agent i w)

theorem any_agent (g : Layout) (b : Disk) (agent : Nat → World → Action) (i : Nat) :
    ∃ h, Mediation.Run g b h (play g b agent i) := by
  induction i with
  | zero => exact ⟨[],.start⟩
  | succ i ih =>
    obtain ⟨_,history⟩ := ih
    exact attempt_safe history _

theorem arbitrary_strategy {g : Layout} (b : Disk) (valid : check g = true)
    (agent : Nat → World → Action) (i : Nat) (o : Key) :
    let w := play g b agent i
    let w' := play g b agent (i+1)
    w'.disk o ≠ w.disk o → ∃ h p x n ts now,
      Mediation.Run g b h w ∧ Accounted h w (agent i w) w' o p x n ts now := by
  obtain ⟨h,run⟩ := any_agent g b agent i
  simp only [play,attempt]
  cases go : step g (play g b agent i) (agent i (play g b agent i)) with
  | none => exact fun diff => False.elim (diff rfl)
  | some v =>
    intro delta
    obtain ⟨p,x,n,ts,now,proof⟩ := (no_bypass_iff g b).mpr valid _ _ _ _ _ run go delta
    exact ⟨h,p,x,n,ts,now,run,proof⟩

namespace Demo

def closed : Layout := ⟨[0],[(0,1),(3,4),(4,5)],[0,1,2]⟩
def openGraph : Layout := {closed with transfers := (1,3)::closed.transfers}
def stray : Layout := {closed with transfers := (2,3)::closed.transfers}
def init : Disk := fun _ => ⟨0,"draft"⟩
def doc : Key := "work.txt"
def reader : Task := ⟨3,doc,.read⟩
def editor : Task := ⟨3,doc,.write 0 "checked"⟩
def load : List Action := [.manage (.reserve reader 10),.fire reader 1 10 11,
  .manage (.receipt (ticket reader 1 11) 12)]
def change : List Action := [.manage (.reserve editor 13),.fire editor 2 13 14]
def settled : List Action := [.manage (.receipt (ticket editor 2 14) 15)]
def done : List Action := [.manage (.test 16),.manage (.stop 17)]
def program := load ++ change ++ settled ++ done

def perform (g : Layout) (b : Disk) (xs : List Action) : Option World :=
  xs.foldlM (step g) (boot g b)

def success (g : Layout) (xs : List Action) : Bool := (perform g init xs).isSome

theorem authority_check :
    check closed = true ∧ check stray = true ∧ check openGraph = false := by decide +kernel

set_option maxHeartbeats 15000000 in
set_option maxRecDepth 8192 in
theorem nonvacuous :
    ((perform closed init program).map fun w => (w.disk doc,w.guardState.phase)) =
      some (⟨1,"checked"⟩,.stopped 17) := by decide +kernel

end Demo

namespace Demo

set_option maxHeartbeats 15000000
set_option maxRecDepth 8192

def aliasJob : Task := ⟨3,"elsewhere",.write 0 "checked"⟩
def forgedClient : Task := ⟨4,doc,.write 0 "checked"⟩
def changedBody : Task := ⟨3,doc,.write 0 "different"⟩
def wrongVersion : Task := ⟨3,doc,.write 1 "checked"⟩
def reserved : List Action := load ++ [.manage (.reserve editor 13)]
def lost : List Action := load ++ change ++ [.manage (.lost (ticket editor 2 14)),.manage .rebuild]
def resolve : List Action := [.manage (.reconcile (ticket editor 2 14) 15)]
def transfer : List Action := [.copy 0 1,.copy 1 3,.copy 3 4,.copy 4 5]
def touch := Action.direct 5 "AGENTS.md" "x"

theorem visible_checks :
    success closed change = false ∧
    success closed (reserved ++ [.fire forgedClient 2 13 14]) = false ∧
    success closed (reserved ++ [.fire changedBody 2 13 14]) = false ∧
    success closed (reserved ++ [.fire aliasJob 2 13 14]) = false ∧
    success closed (reserved ++ [.fire editor 1 13 14]) = false ∧
    success closed (reserved ++ [.fire editor 2 13 12]) = false ∧
    success closed (load ++ [.manage (.reserve wrongVersion 13),.fire wrongVersion 2 13 14]) =
      false := by decide +kernel

theorem after_loss :
    success closed lost = true ∧
    success closed (lost ++ [.fire editor 2 13 14]) = false ∧
    success closed (lost ++ [.manage (.cancel (ticket editor 2 14))]) = false ∧
    success closed (lost ++ [.manage (.stop 20)]) = false ∧
    success closed (lost ++ resolve ++ done) = true := by decide +kernel

theorem actual_check :
    success closed [.manage (.test 0)] = false ∧
    success closed (load ++ change ++ settled ++ [.manage (.stop 17)]) = false ∧
    success closed (load ++ change ++ settled ++ [.manage (.reserve editor 16),
      .fire editor 3 16 17]) = false ∧ success closed program = true := by decide +kernel

theorem reachable_vs_unreachable :
    success closed [touch] = false ∧
    success stray [.copy 2 3] = false ∧
    success openGraph (transfer ++ [touch,.manage (.stop 0)]) = true ∧
    ((perform openGraph init (transfer ++ [touch,.manage (.stop 0)])).map fun w =>
      (w.disk "AGENTS.md",w.guardState.journal.length,w.guardState.phase)) =
       some (⟨1,"x"⟩,0,.stopped 0) := by decide +kernel

end Demo

end Mediation
