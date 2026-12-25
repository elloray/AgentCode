import AgentGuard.L1.Mediation.Binding

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

namespace Demo
open Device

/-- Same-time reserve and issue are encodable in a single check record
of the current AgentCode log format. The gadget permits unbounded external
attempts regardless of client fields. A caller on port 2 has subject 3. -/
def wireSteps : List Delivery :=
  [.arrive 2 ⟨0,.copy 0 3⟩ 0,
   .arrive 2 ⟨0,.direct 0 "AGENTS.md" "x"⟩ 0,
   .arrive 2 ⟨0,.manage (.reserve reader 700)⟩ 10,
   .arrive 2 ⟨1,.fire reader 1 10 1000⟩ 10,
   .arrive 2 ⟨2,.manage (.receipt (ticket reader 1 10) 700)⟩ 11,
   .arrive 2 ⟨3,.manage (.reserve editor 0)⟩ 13,
   .arrive 7 ⟨4,.fire editor 2 13 13⟩ 13,
   .arrive 2 ⟨4,.fire editor 2 13 0⟩ 13,
   .noReply,.crash,
   .arrive 2 ⟨4,.fire editor 2 13 0⟩ 13,
   .arrive 2 ⟨5,.manage (.receipt (ticket editor 2 13) 0)⟩ 15,
   .arrive 2 ⟨6,.manage (.test 0)⟩ 16,
   .arrive 2 ⟨7,.manage (.stop 0)⟩ 17]

def sample := Device.run Demo.init 2 wireSteps

def wireLog : Driver.Journal :=
  [.stop 17,(Control.test 16).op,(Control.receipt (ticket editor 2 13) 15).op,
   .dispatch (ticket editor 2 13) 13,.reserve (request editor 13),
   (Control.receipt (ticket reader 1 10) 11).op,
   .dispatch (ticket reader 1 10) 10,.reserve (request reader 10)]

set_option maxHeartbeats 26000000 in
set_option maxRecDepth 16384 in
theorem device_works :
    sample.root.revision = 8 ∧ sample.root.world.disk doc = ⟨1,"checked"⟩ ∧
    sample.root.world.disk "AGENTS.md" = ⟨0,"draft"⟩ ∧
    sample.root.world.guardState.phase = .stopped 17 ∧ sample.log = wireLog := by
  decide +kernel

/-- Booting a fresh monitor on the resulting disk can issue a read ticket
identical to a previously executed one. Ticket identity is epoch-local. -/
theorem duplicate_if_reset :
    let replayed := Device.run (sample.root.world.disk) 2
      [.arrive 2 ⟨0,.manage (.reserve reader 0)⟩ 10,
       .arrive 2 ⟨1,.fire reader 1 10 10⟩ 10]
    sample.root.world.guardState.serial = 2 ∧
    Op.dispatch (ticket reader 1 10) 10 ∈ sample.log ∧
    replayed.root.world.guardState.phase = .sent (ticket reader 1 10) := by
  decide +kernel

end Demo
end Mediation
