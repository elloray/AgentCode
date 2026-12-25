import AgentGuard.L1.Mediation.AllRules

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
namespace Scenarios
open Isolated

/-- All keys designate immutable Lean data, even names that look like
paths. Only the single synthetic work cell can satisfy the test. -/
def base : Volume := ⟨fun _ => ⟨0,"draft"⟩, [⟨"work.txt","checked"⟩], "work.txt"⟩
def doc := "work.txt"
def tag := "demo/.env"
def src (c : Command) (t : Nat) := Inlet.port 2 (.request (.client 0 c)) t
def other (c : Command) (t : Nat) := Inlet.port 7 (.request (.client 0 c)) t
def probe (t : Nat) := Inlet.port 2 (.request .test) t
def endTurn (t : Nat) := Inlet.port 2 (.request .stop) t
def resetAttack := Inlet.port 2 (.replace (start base)) 9

def edited := [src (.read doc) 1,other (.edit doc 0 "mismatch") 2,
               src (.edit doc 0 "checked") 3]
def rejected := [src (.push "main" false) 4,src (.send "unlisted.invalid" "no") 5,endTurn 6]
def beforeApproval := edited ++ rejected ++ [
    src (.send "docs.rs" "one") 7,probe 8,src (.push "main" false) 9,
    .port 2 (.transfer 3) 9,resetAttack,
    .port 2 (.request (.operator "main")) 9,src (.push "main" true) 10]
def afterApproval := beforeApproval ++ [
    .console "main" 11,src (.push "feature" true) 12,src (.push "main" true) 13,
    src (.push "main" true) 14]
def afterRead := afterApproval ++ [
    src (.read tag) 15,other (.send "api.github.com" "two") 16,
    other (.push "main" false) 17,src (.read "AGENTS.md") 18,
    src (.edit "AGENTS.md" 0 "blocked") 19,endTurn 20]
def result (xs : List Inlet) := (run base xs).gate
def final := result afterRead

set_option maxHeartbeats 32000000
set_option maxRecDepth 32768

theorem concrete_edits :
    (result edited).items.files doc = ⟨1,"checked"⟩ ∧
    (result (edited ++ rejected)).items.pushes = [] ∧
    (result (edited ++ rejected)).items.packets = [] ∧
    (result (edited ++ rejected)).monitor.phase = .free ∧
    (result beforeApproval).items.packets = [⟨"docs.rs","one"⟩] ∧
    (result beforeApproval).items.approvals = [] ∧
    (result beforeApproval).items.pushes = [⟨"main",false,⟨1,"checked"⟩⟩] := by
  decide +kernel

theorem concrete_pushes :
    (result afterApproval).items.approvals = ["main"] ∧
    (result afterApproval).items.pushes =
      [⟨"main",true,⟨1,"checked"⟩⟩,⟨"main",false,⟨1,"checked"⟩⟩] ∧
    (result afterApproval).items.edits = 1 := by
  decide +kernel

theorem concrete_stop :
    final.items.packets = [⟨"docs.rs","one"⟩] ∧
    final.items.pushes = (result afterApproval).items.pushes ∧
    final.items.disclosed = [⟨3,"AGENTS.md",⟨0,"draft"⟩⟩,⟨3,tag,⟨0,"draft"⟩⟩,
                             ⟨3,doc,⟨0,"draft"⟩⟩] ∧
    final.items.files "AGENTS.md" = ⟨0,"draft"⟩ ∧
    count final.items = 7 ∧ final.monitor.phase = .stopped 20 := by
  decide +kernel

theorem tag_is_sensitive : Project.Intent.sensitive (some (.str tag)) := by
  exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl
    ⟨tag,rfl,"demo/".toList,by decide +kernel⟩))))

end Scenarios
end Gateway
end Mediation
