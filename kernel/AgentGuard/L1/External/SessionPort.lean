import AgentGuard.L1.External.Router

/-!
The client-facing process drops its launch, network, update and approval
rights before opening the input stream. All writes are exclusive creations.
A decoded record must have both the designated name class and the kind.
The platform's enforcement of the creation and immutability premises is
checked separately at startup.
-/
namespace AgentGuard.L1.Runtime.External.SessionPort
open AgentGuard.L1.Runtime.Owner

inductive Area | data | admin deriving DecidableEq, Repr
inductive Kind
  | start | close | select | drain | rotate | review | approve | claim | applied
  deriving DecidableEq, Repr

def area : Kind → Area
  | .start | .close | .select | .drain => .data
  | .rotate | .review | .approve | .claim | .applied => .admin

def name : Kind → String
  | .start => "open"
  | .close => "close"
  | .select => "select"
  | .drain => "drain"
  | .rotate => "rotate"
  | .review => "review"
  | .approve => "approve"
  | .claim => "claim"
  | .applied => "applied"

def kinds := [Kind.start,.close,.select,.drain,.rotate,.review,.approve,.claim,.applied]

def suffix : Area → String
  | .data => ".row"
  | .admin => ".admin"

def table := String.join (kinds.map (fun k => name k ++ " " ++ suffix (area k) ++ "\n"))

def decode (tag ext : String) : Option Kind :=
  kinds.find? fun k => name k == tag && suffix (area k) == ext

theorem roundtrip (k) : decode (name k) (suffix (area k)) = some k := by
  cases k <;> decide +kernel

theorem exact {k tag ext} (seen : decode tag ext = some k) :
    name k = tag ∧ suffix (area k) = ext := by
  simpa only [Bool.and_eq_true,beq_iff_eq] using List.find?_some seen

theorem data_only {k tag} (seen : decode tag ".row" = some k) :
    k = .start ∨ k = .close ∨ k = .select ∨ k = .drain := by
  have h := (exact seen).2
  cases k <;> simp [area,suffix] at *

structure Row where
  tag : String
  ext : String
  kind : Kind
  body : String

def valid (r : Row) : Prop := decode r.tag r.ext = some r.kind
def administration (log : List Row) := log.filter (fun r => area r.kind == .admin)

/-- Even arbitrary data outputs from a compromised session cannot produce
an administrative record in a recognized history. A malformed record
makes the history unavailable. Dropping whole prefixes is excluded here. -/
theorem administration_retained (previous added : List Row)
    (exclusive : ∀ r ∈ added, r.ext = ".row")
    (checked : ∀ r ∈ added, valid r) :
    administration (previous ++ added) = administration previous := by
  have none : administration added = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro r mem
    have read := checked r mem
    unfold valid at read
    rw [exclusive r mem] at read
    rcases data_only read with h|h|h|h <;> simp [h,area]
  unfold administration at *
  rw [List.filter_append,none,List.append_nil]

def instruction (raw : String) : String :=
  match Owner.Wire.parse raw with
  | some (.announcement _) | some (.selection _) | some (.refusal ..) =>
    Router.evaluate "instruction" raw
  | _ => "null"

def query (mode raw : String) : String :=
  match mode with
  | "i" => instruction raw
  | "p" => Router.evaluate "plan" raw
  | "v" => Router.evaluate "vote" raw
  | _ => "deny"

theorem no_management (raw : String) :
    query "publish-vote" raw = "deny" ∧ query "reconcile" raw = "deny" ∧
    query "publish" raw = "deny" ∧ query "genesis" raw = "deny" := by
  exact ⟨rfl,rfl,rfl,rfl⟩

theorem no_publish_instruction {raw q c} (publish : Owner.Wire.parse raw = some (.publishing q c)) :
    query "i" raw = "null" := by simp [query,instruction,publish]

theorem replay {raw record} (ok : query "v" raw = "A " ++ record) :
    raw = record ∧ ∃ x b, Protocol.parse record = some x ∧ Protocol.verified x b ∧
      Machine.cas (Protocol.disk x) b.request x.instruction =
        some (Machine.advanced (Protocol.disk x) x.peer b.reply) :=
  Router.private_vote ok

end AgentGuard.L1.Runtime.External.SessionPort
