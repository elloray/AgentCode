import AgentGuard.L1.Machine
import AgentGuard.L1.Examples.Contract

namespace AgentGuard.L1

/-! A positive path exercised on a rule loaded from examples/review-policy.md.
The tool contract and authenticity of reviews still belong to the trusted host. -/
open AgentGuard.Protocol Monitor
namespace Contracts
set_option maxHeartbeats 6000000
set_option maxRecDepth 8192

def execute (rs : List Rule) (s : State) : List Op → Option State
  | [] => some s
  | op :: more => (advance rs s op).bind (fun s' => execute rs s' more)

theorem executable_reaches {rs s s'} (ops : List Op) (reached : Reach rs s)
    (ok : execute rs s ops = some s') : Reach rs s' := by
  induction ops generalizing s with
  | nil => simp [execute] at ok; exact ok ▸ reached
  | cons op more ih =>
    cases next : advance rs s op with
    | none => simp [execute,next] at ok
    | some t =>
      simp only [execute,next,Option.bind_some] at ok
      exact ih (.tick _ reached next) ok

def accepted (ops : List Op) : Bool := (execute contract (initial contract) ops).isSome
def parties (second : String) : Fields :=
  [("contractId",.str "D"),("version",.num 3),("verdict",.str "pass"),
   ("author",.str "owner"),("reviewer1",.str "r1"),("reviewer2",.str second)]
def attest (second : String) : Event :=
  ⟨⟨"$host:reviewed",parties second,100⟩,true,[],100⟩
def request (version : Int) (now : Nat) : Request :=
  ⟨"agent","sdk","archive D version " ++ toString version,
   ⟨"archive_contract",[("contractId",.str "D"),("version",.num version)],now⟩⟩
def held : Ticket := ⟨1,request 3 399⟩
def onWire : Ticket := held.fresh 400
def returned : Receipt := ⟨true,[("receiptId",.str "C1")],401⟩
def plan : List Op := [.fact (attest "r2"),.reserve held.req]
def launched : List Op := plan ++ [.dispatch held 400]
def unknownOps := launched ++ [.ambiguous onWire, .rebuild]
def results := unknownOps ++ [.reconcile onWire returned]

theorem positive_and_recovery :
    accepted (launched ++ [.receipt onWire returned, .stop 402]) = true ∧
    accepted (results ++ [.stop 402]) = true ∧
    accepted (results ++ [.reserve (request 3 402)]) = false := by decide +kernel

theorem recheck_at_send :
    accepted plan = true ∧ accepted launched = true ∧
    accepted (plan ++ [.dispatch held 401]) = false ∧
    accepted (plan ++ [.dispatch {held with req := {held.req with raw := "changed"}} 400]) = false := by
  decide +kernel

theorem approvals_and_scope :
    accepted [.reserve held.req] = false ∧
    accepted [.fact (attest "r1"), .reserve held.req] = false ∧
    accepted [.fact (attest "r2"), .reserve (request 4 399)] = false ∧
    accepted [.reserve {held.req with call := (attest "r2").call}] = false := by decide +kernel

theorem ambiguity_and_identity :
    accepted (unknownOps ++ [.dispatch held 400]) = false ∧
    accepted (unknownOps ++ [.release onWire]) = false ∧
    accepted (unknownOps ++ [.reconcile {onWire with id := 2} returned]) = false ∧
    accepted (unknownOps ++ [.stop 402]) = false ∧
    accepted (results ++ [.reconcile onWire returned]) = false := by decide +kernel

theorem predispatch_cancel_and_restart :
    accepted (plan ++ [.release held,.reserve held.req,.dispatch held 400]) = false ∧
    accepted (plan ++ [.release held,.reserve held.req,.dispatch {held with id := 2} 400]) = true := by
  decide +kernel

-- Move the send inside the 300 second validity window to isolate single-use consumption.
def early := held.fresh 399
def earlyOk : Receipt := {returned with ts := 399}
theorem used_once_in_window :
    accepted (plan ++ [.dispatch held 399, .receipt early earlyOk]) = true ∧
    accepted (plan ++ [.dispatch held 399, .receipt early earlyOk, .reserve (request 3 400)]) = false ∧
    accepted (plan ++ [.dispatch held 399, .receipt early {earlyOk with ok := false, out := []},
      .reserve (request 3 400)]) = true := by decide +kernel

theorem empty_stop_without_delivery : accepted [.stop 0] = true := by decide +kernel
end Contracts

namespace ReservationExample
def cap : List Rule :=
  [{ id := "cap", kind := .limit {tools := ["choose"]} 1 (.consecutiveSame "letter") }]
def pick (v : String) : Call := ⟨"choose",[("letter",.str v)],0⟩
def first : Event := ⟨pick "A",true,[],0⟩
/-- The order defined by pending reservations is a different semantics from actual successes.
If the reservation for B disappears, a second A must be checked again for serial compliance. -/
theorem streak_at_reserve :
    Run cap [first] ∧
    checkFastWithPending cap (replayFast cap [first]) [] (pick "B") = true ∧
    checkFastWithPending cap (replayFast cap [first]) [pick "B"] (pick "A") = true ∧
    allowed cap [first] (pick "A") = false ∧
    ¬ Run cap [first,first] := by
  refine ⟨.step _ .nil (by decide +kernel),by decide +kernel,by decide +kernel,
          by decide +kernel,?_⟩
  intro path
  have blocked : allowed cap [first] first.call = false := by decide +kernel
  cases path with
  | step _ _ yes => rw [blocked] at yes; contradiction
end ReservationExample

end AgentGuard.L1
