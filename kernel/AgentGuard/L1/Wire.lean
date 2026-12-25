import AgentGuard.L1.Boundary
import AgentGuard.L1.Seal

/-! The exact request router used by the executable, up to JSON rendering. -/
namespace AgentGuard.L1.Wire
open AgentGuard.Protocol Monitor

def command (req : Json) := (req.getObjVal? "cmd").bind Json.getStr?

def errResp (msg : String) : Json :=
  Json.mkObj [("ok", toJson false), ("error", toJson msg)]

def handleRequest (req : Json) : Json :=
  match command req with
  | .error e => errResp s!"missing cmd: {e}"
  | .ok "protocolL1" => L1.Codec.handle req
  | .ok "protocolL1Session" => L1.Audit.submit req
  | .ok "protocolL1Audit" => L1.Audit.inspect req
  | .ok "protocolL1Sealed" => L1.Seal.inspect req
  | .ok "protocolL1Snapshot" => L1.View.handle req
  | .ok "protocolL1Live" => L1.Boundary.handle req
  | .ok "protocolPageOpen" => Protocol.handleProtocolPageOpen req
  | .ok "protocolContract" => Protocol.handleProtocolContract req
  | .ok "protocolCheck" => Protocol.handleProtocolCheck req
  | .ok "protocolAudit" => Protocol.handleProtocolAudit req
  | .ok "protocolInitFast" => Protocol.handleProtocolInitFast req
  | .ok "protocolEvalFast" => Protocol.handleProtocolEvalFast req
  | .ok "protocolCommitFast" => Protocol.handleProtocolCommitFast req
  | .ok "protocolPresets" => Protocol.handleProtocolPresets
  | .ok other => errResp s!"unknown cmd: {other}"


def selected (line : String) := (Json.parse line).bind command

def reply (line : String) : Json :=
  match Json.parse line with
  | .error e => errResp s!"json parse error: {e}"
  | .ok j => handleRequest j

theorem routed {line name} (selector : selected line = .ok name) :
    ∃ j, Json.parse line = .ok j ∧ command j = .ok name ∧ reply line = handleRequest j := by
  cases h : Json.parse line with
  | error => simp [selected,h,Except.bind] at selector
  | ok j => exact ⟨j,rfl,by simpa [selected,h,Except.bind] using selector,by simp [reply,h]⟩

theorem malformed {line e} (failure : Json.parse line = .error e) :
    (reply line).getObjVal? "issued" ≠ .ok (.bool true) := by
  rw [reply,failure]
  intro yes
  contradiction

def Origin (j : Json) (p : Boundary.Prefix) (i : Codec.Input) : Prop :=
  (command j = .ok "protocolL1" ∧ p = ⟨[],0⟩ ∧ Codec.parse j = .ok i) ∨
  (command j = .ok "protocolL1Live" ∧ Boundary.parse j = .ok (p,i))

/-- Both production paths must return the exact dispatch binding. In strict
mode the history starts at genesis. Compatibility mode takes prior evidence
from the host. A snapshot is excluded on purpose and cannot issue a ticket. -/
theorem dispatch {line}
    (selector : selected line = .ok "protocolL1" ∨ selected line = .ok "protocolL1Live")
    (grant : (reply line).getObjVal? "issued" = .ok (.bool true)) :
    ∃ j p i rs prior t now, Json.parse line = .ok j ∧ Origin j p i ∧
      Policy.install i.source i.reference i.loaded i.wire = some rs ∧
      Boundary.restore rs p i.journal = some prior ∧ prior.phase = .held t ∧
      i.next = some (.dispatch t now) ∧ t.req.call.ts ≤ now ∧
      (reply line).getObjVal? "binding" = .ok (.str t.req.raw) ∧
      Policy.Means i.source (events prior.journal) (t.fresh now).req.call := by
  have reached : ∃ j p i s req, Json.parse line = .ok j ∧ Origin j p i ∧
      Boundary.execute p i = some (s,some req) ∧
      (reply line).getObjVal? "binding" = .ok (.str req.raw) := by
    rcases selector with strict | live
    · obtain ⟨j,parse,cmd,eq⟩ := routed strict
      have route : reply line = Codec.handle j := by rw [eq,handleRequest,cmd]; rfl
      rw [route] at grant ⊢
      obtain ⟨i,s,req,_,_,parsed,run,_,_,_,binding⟩ := Codec.wire_issued j grant
      exact ⟨j,⟨[],0⟩,i,s,req,parse,.inl ⟨cmd,rfl,parsed⟩,by rw [Boundary.agrees,run],binding⟩
    · obtain ⟨j,parse,cmd,eq⟩ := routed live
      have route : reply line = Boundary.handle j := by rw [eq,handleRequest,cmd]; rfl
      rw [route] at grant ⊢
      obtain ⟨p,i,s,req,parsed,run,binding⟩ := Boundary.wire_dispatch j grant
      exact ⟨j,p,i,s,req,parse,.inr ⟨cmd,parsed⟩,run,binding⟩
  obtain ⟨j,p,i,_,_,parse,origin,run,binding⟩ := reached
  obtain ⟨rs,prior,t,now,policy,path,send,held,rfl,time,allowed,_⟩ := Boundary.dispatch run
  exact ⟨j,p,i,rs,prior,t,now,parse,origin,policy,path,held,send,time,binding,allowed⟩

theorem snapshot {line} (selector : selected line = .ok "protocolL1Snapshot") :
    ∃ j, Json.parse line = .ok j ∧ reply line = View.handle j ∧
      (reply line).getObjVal? "issued" ≠ .ok (.bool true) := by
  obtain ⟨j,parse,cmd,eq⟩ := routed selector
  have route : reply line = View.handle j := by rw [eq,handleRequest,cmd]; rfl
  exact ⟨j,parse,route,by rw [route]; exact View.no_authority j⟩

end AgentGuard.L1.Wire
