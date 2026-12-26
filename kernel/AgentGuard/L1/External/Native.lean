import AgentGuard.L1.External.Concrete
import AgentGuard.L1.External.DeviceStep

/-! A successful run uses the long selector, not just the abstract
comparison. One malformed image precedes the successful write. -/
namespace AgentGuard.L1.Runtime.External.Native
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open Mediation Mediation.Gateway Host

set_option Elab.async false
set_option maxHeartbeats 32000000
set_option maxRecDepth 32768

def target : Registry.Op → Registry.Op
  | .receive f => .receive {f with image := if f.image = A64.bytes then Permit.image
                                            else Permit.image.take 43}
  | other => other

def run (revoke : Bool) : Registry.Run :=
  ⟨"domain",Concrete.seed,fun n _ => target (Concrete.schedule revoke n)⟩

theorem changed :
    DeviceStep.selected (run false) 7 = [⟨"x",0,"b"⟩] ∧
    DeviceStep.selected (run false) 8 = [⟨"x",1,"c"⟩] ∧
    DeviceStep.selected (run false) 9 = [⟨"x",1,"c"⟩] ∧
    (DeviceStep.state (run false) 9).store.cursor = 2 := by decide +kernel

theorem revoked :
    (DeviceStep.state (run true) 9).epoch = 1 ∧
    DeviceStep.selected (run true) 9 = [⟨"x",0,"b"⟩] := by decide +kernel

end AgentGuard.L1.Runtime.External.Native
