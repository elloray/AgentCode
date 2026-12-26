import AgentGuard.L1.External.Control

/-!
The deployment label describes actual available evidence. This build has
no independent platform root. In particular, no field carried on any
request can manufacture a certificate for a hostile workstation.
-/
namespace AgentGuard.L1.Runtime.External.Admission
open Control

def role : String → Option Role
  | "desktop" => some .desktop
  | "localAdmin" => some .localAdmin
  | "replica" => some .replica
  | "guest" => some .guest
  | "network" => some .network
  | "sync" => some .sync
  | "automation" => some .automation
  | "ci" => some .ci
  | "backup" => some .backup
  | "helpdesk" => some .helpdesk
  | "platform" => some (.critical .platform)
  | "receiverAdmin" => some (.critical .receiverAdmin)
  | "buildA" => some (.builder false)
  | "buildB" => some (.builder true)
  | "voteA" => some (.voter false)
  | "voteB" => some (.voter true)
  | "actuator" => some (.critical .actuator)
  | "registry" => some (.critical .registry)
  | "publication" => some (.critical .publication)
  | "operator" => some (.critical .operator)
  | "observer" => some (.critical .observer)
  | "policy" => some (.critical .policy)
  | "restore" => some (.critical .restore)
  | "startup" => some (.critical .startup)
  | "disclosure" => some (.critical .disclosure)
  | _ => none

def required : Edges := specimen ++
  [(.critical .startup,.critical .observer),(.critical .startup,.critical .restore),
   (.critical .actuator,.critical .registry),(.critical .actuator,.critical .disclosure),
   (.critical .startup,.critical .operator),(.critical .startup,.critical .publication),
   (.localAdmin,.sync),(.sync,.replica),(.desktop,.automation),(.automation,.ci),
   (.ci,.guest),(.replica,.backup),(.backup,.replica),(.localAdmin,.helpdesk),
   (.helpdesk,.desktop),(.critical .platform,.critical .startup),
   (.critical .platform,.critical .restore),(.critical .receiverAdmin,.critical .publication),
   (.critical .platform,.critical .receiverAdmin)]

def inventory (j : Json) : Option Edges := do
  let fields ← j.getArr?.toOption
  guard (fields.size ≤ 64)
  fields.toList.mapM fun pair => do
    let [.str x,.str y] := (← pair.getArr?.toOption).toList | none
    return (← role x,← role y)

def allowed (grade : String) (edges : Edges) : Bool :=
  decide (grade = "authority-local" ∧ edges.Nodup) &&
  required.all (edges.contains ·) && certified edges

def acceptRequest (j : Json) : Bool :=
  match j.getArr?.toOption.map Array.toList with
  | some [.str "control-1",.str name,graph] =>
    (inventory graph).any (allowed name)
  | _ => false

theorem admitted {grade edges} (ok : allowed grade edges = true) :
    grade = "authority-local" ∧ edges.Nodup ∧ (∀ e ∈ required, e ∈ edges) ∧
    certified edges = true := by
  obtain ⟨prior,barrier⟩ := Bool.and_eq_true_iff.mp ok
  obtain ⟨tag,complete⟩ := Bool.and_eq_true_iff.mp prior
  obtain ⟨localTag,unique⟩ := of_decide_eq_true tag
  exact ⟨localTag,unique,fun e needed => by
    simpa using List.all_eq_true.mp complete e needed,barrier⟩

theorem only_declared {j} (ok : acceptRequest j = true) :
    ∃ graph edges, j.getArr?.toOption.map Array.toList =
      some [.str "control-1",.str "authority-local",graph] ∧
      inventory graph = some edges ∧ certified edges = true ∧
      (∀ e ∈ required, e ∈ edges) := by
  unfold acceptRequest at ok
  split at ok
  · rename_i name g parsed
    cases h : inventory g with
    | none => simp [h] at ok
    | some es =>
      have good : allowed name es = true := by simpa [h] using ok
      obtain ⟨rfl,_,covered,cert⟩ := admitted good
      exact ⟨g,es,parsed,h,cert,covered⟩
  · contradiction

theorem no_upgrade (graph : Json) :
    acceptRequest (.arr #[.str "control-1",.str "host-compromised",graph]) = false := by
  change (inventory graph).any (allowed "host-compromised") = false
  cases inventory graph <;> simp [allowed]

theorem local_checks :
    allowed "authority-local" required = true ∧
    allowed "authority-local" required.tail = false ∧
    allowed "authority-local" ((.desktop,.critical .restore)::required) = false ∧
    allowed "authority-local" ((.localAdmin,.critical .policy)::required) = false ∧
    allowed "authority-local" ((.builder false,.voter true)::required) = false ∧
    allowed "authority-local" ((.guest,.critical .registry)::required) = false ∧
    allowed "authority-local" ((.desktop,.critical .operator)::required) = false ∧
    allowed "authority-local" ((.desktop,.critical .publication)::required) = false := by
  decide +kernel

end AgentGuard.L1.Runtime.External.Admission
