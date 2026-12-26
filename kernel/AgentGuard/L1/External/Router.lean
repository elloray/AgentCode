import AgentGuard.L1.External.Admission
import AgentGuard.L1.External.ReceiverStep
import AgentGuard.L1.External.Permit
import AgentGuard.L1.Runtime.Managed

/-! Private, stateless validator. The guest protocol has no access to the
service mode, the administrative endpoint or the ability to issue votes. -/
namespace AgentGuard.L1.Runtime.External.Router
open Owner

def textOnly : Trial.Case → Bool
  | .text .. => true
  | _ => false

def genesis (raw : String) : Bool :=
  match (Gate.parsePage raw).toOption with
  | none => false
  | some page =>
    let h := page.history
    Chain.check h && h.entries.isEmpty && h.tape.isEmpty &&
      (Trial.casesOf h.scope.suite).toOption.any fun cases =>
        cases.all textOnly && decide (0 < cases.length ∧ cases.length ≤ 64 ∧
          cases.length = h.scope.cases ∧ h.scope.setup.files = h.objects ∧
          h.spent = 0 ∧ h.passed = none ∧ h.stopped = false ∧ page.evidence = none)

def yes (ok : Bool) : String := if ok then "ok" else "deny"

def grade (raw : String) := (Text.parse raw).toOption.any Admission.acceptRequest

def evaluate (mode raw : String) : String :=
  match mode with
  | "preflight" => yes (grade raw)
  | "genesis" => yes (genesis raw)
  | "vote" => Protocol.answer raw
  | "publish" => yes (PublicationGate.issue raw)
  | "publish-vote" => ReceiverStep.answer raw
  | "reconcile" => yes ((Text.parse raw).toOption.any Settlement.inspect)
  | "plan" => Managed.evaluate raw
  | "instruction" => Owner.Wire.evaluate raw
  | _ => "deny"

theorem starts {raw} (ok : evaluate "genesis" raw = "ok") :
    ∃ p, (Gate.parsePage raw).toOption = some p ∧ Chain.check p.history = true ∧
      p.history.entries = [] ∧ p.history.tape = [] ∧
      ∃ cs, (Trial.casesOf p.history.scope.suite).toOption = some cs ∧
        cs.all textOnly = true ∧ 0 < cs.length ∧ cs.length ≤ 64 := by
  have g : genesis raw = true := by simpa [evaluate,yes] using ok
  unfold genesis at g
  split at g
  · contradiction
  · rename_i p page
    simp only [Bool.and_eq_true,List.isEmpty_iff] at g
    obtain ⟨⟨⟨checked,empty⟩,tape⟩,cases⟩ := g
    refine ⟨p,page,checked,empty,tape,?_⟩
    cases h : (Trial.casesOf p.history.scope.suite).toOption with
    | none => simp [h] at cases
    | some cs =>
      simp [h] at cases
      exact ⟨cs,rfl,List.all_eq_true.mpr cases.1,cases.2.1,cases.2.2.1⟩

theorem private_vote {raw record} (ok : evaluate "vote" raw = "A " ++ record) :
    raw = record ∧ ∃ x b, Protocol.parse record = some x ∧ Protocol.verified x b ∧
      Machine.cas (Protocol.disk x) b.request x.instruction =
        some (Machine.advanced (Protocol.disk x) x.peer b.reply) := by
  obtain ⟨rfl,vote⟩ := Protocol.exact_answer ok
  obtain ⟨x,b,seen,_,verified,_,_,commit⟩ := Protocol.voted vote
  exact ⟨rfl,x,b,seen,verified,commit⟩

theorem preflight {raw} (ok : evaluate "preflight" raw = "ok") :
    ∃ j graph es, (Text.parse raw).toOption = some j ∧
      j.getArr?.toOption.map Array.toList =
        some [.str "control-1",.str "authority-local",graph] ∧
      Admission.inventory graph = some es ∧ Control.certified es = true ∧
      (∀ e ∈ Admission.required, e ∈ es) := by
  have g : grade raw = true := by simpa [evaluate,yes] using ok
  cases h : (Text.parse raw).toOption with
  | none => simp [grade,h] at g
  | some j =>
    have adm : Admission.acceptRequest j = true := by simpa [grade,h] using g
    obtain ⟨graph,es,tag,parsed,cert,edges⟩ := Admission.only_declared adm
    exact ⟨j,graph,es,rfl,tag,parsed,cert,edges⟩

theorem publication {raw} :
    evaluate "publish" raw = "ok" ↔ PublicationGate.issue raw = true := by
  simp [evaluate,yes]

theorem private_publication {frame raw}
    (ok : evaluate "publish-vote" frame = "A " ++ raw) :
    frame = raw ∧ ReceiverStep.exactVote raw = some raw := ReceiverStep.exact_answer ok

theorem reconcile {raw} (ok : evaluate "reconcile" raw = "ok") :
    ∃ j, (Text.parse raw).toOption = some j ∧ Settlement.inspect j = true := by
  cases h : (Text.parse raw).toOption with
  | none => simp [evaluate,h,yes] at ok
  | some j => exact ⟨j,rfl,by simpa [evaluate,h,yes] using ok⟩

end AgentGuard.L1.Runtime.External.Router
