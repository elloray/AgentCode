import AgentGuard.L1.Runtime.Supervisor
import AgentGuard.L1.Runtime.Client
import AgentGuard.L1.Runtime.Topology
import AgentGuard.L1.Runtime.Managed
import AgentGuard.L1.Runtime.OwnerWitness
import AgentGuard.L1.External.Bundle

/-!
A concrete, successful execution. All data here are synthetic, including
the received measurement strings. There is a separate real launch test
using the installed programs and actual measurements.
-/
namespace AgentGuard.L1.Runtime.Witness
open Mediation.Gateway Supervisor

def setup : Setup :=
  ⟨"a", [⟨"x",0,"b"⟩], [⟨"x","c"⟩], "x", ["main"], []⟩

def prior := r#"[{"key":"x","version":0,"text":"b"}]"#
def later := r#"[{"key":"x","version":1,"text":"c"}]"#

def sampleInventory := "{" ++ String.intercalate "," (
    ["build","kernel","supervisor","worker","policy","program","proofs","git","curl","python","suite"].map
      (fun name => "\"" ++ name ++ "\":\"" ++ Installation.policy ++ "\"")) ++
    ",\"platform\":\"sample\"}"

def opening :=
  r#"{"setup":{"epoch":"a","files":"# ++ prior ++
  r#","checks":[{"key":"x","expected":"c"}],"artifact":"x","branches":["main"],"hosts":[]},"observed":"# ++
  prior ++ r#","isolation":{"files":true,"network":true,"git":true,"control":true,"inherited":true,"process":true,"anchor":true},"approved":"# ++
  sampleInventory ++ ",\"measured\":" ++ sampleInventory ++ "}"

def packet (mode revision action seen : String) (extra : String := "") :=
  "{\"cmd\":\"" ++ mode ++ "\",\"frame\":{\"epoch\":\"a\",\"base\":" ++ revision ++
  ",\"port\":0,\"source\":{\"agent\":" ++ action ++ "}},\"observed\":" ++ seen ++ extra ++ "}"

def request (revision action before : String) : Signal :=
  .offer .guest (packet "prepare" revision action before)

def tx (revision action before after : String) (extra : String := "") : List Signal :=
  [request revision action before,.persist,.apply,.receipt (packet "confirm" revision action after extra),
    .record,.confirm,.finish]

def read := r#"{"op":"read","key":"x"}"#
def edit := r#"{"op":"edit","key":"x","version":0,"text":"c"}"#
def test := r#"{"op":"test"}"#
def push := r#"{"op":"push","branch":"main","force":false}"#
def stop := r#"{"op":"stop"}"#
def receipt := r#","tests":{"exit":0,"executed":2,"tested":"# ++ later ++ "}"

def prefix1 := [request "0" edit prior,.persist,.apply] ++
    tx "0" read prior prior ++ tx "1" edit prior later
def prefix2 := prefix1 ++ [request "2" push later,.persist,.apply,request "2" stop later]
def success := prefix2 ++ tx "2" test later later receipt ++
    tx "3" push later later ++ tx "4" stop later later
def blocked := prefix2 ++ tx "2" test later later ++ tx "3" push later later

set_option maxHeartbeats 32000000
set_option maxRecDepth 32768

theorem boots : Wire.boot opening = some (setup,initial setup) := by
  have cfg : (Wire.boot opening).map Prod.fst = some setup := by decide +kernel
  obtain ⟨⟨b,s⟩,ok,eq⟩ := Option.map_eq_some_iff.mp cfg
  change b = setup at eq
  subst b
  obtain ⟨_,_,_,_,_,_,_,_,_,_,rfl⟩ := Wire.measured_boot ok
  exact ok

theorem rejects_early :
    (Supervisor.execute setup prefix2).trace.length = 2 ∧
    (Supervisor.execute setup prefix2).device.pushes = [] ∧
    (Supervisor.execute setup prefix2).current.gate.monitor.phase = .free := by
  decide +kernel

theorem completes :
    (Supervisor.execute setup success).volume = [⟨"x",1,"c"⟩] ∧
    (Supervisor.execute setup success).device.pushes = [⟨"main",false,⟨1,"c"⟩⟩] ∧
    count (Supervisor.execute setup success).device = 3 ∧
    (Supervisor.execute setup success).current.serial = 5 ∧
    (Supervisor.execute setup success).current.gate.monitor.phase = .stopped 5 := by
  decide +kernel

theorem no_receipt_no_push :
    (Supervisor.execute setup blocked).device.pushes = [] ∧
    (Supervisor.execute setup blocked).current.serial = 3 := by
  decide +kernel

def isFrozen : Host.Stage → Bool
  | .frozen => true
  | _ => false

def lineResult := (Wire.transmit setup (initial setup) (packet "prepare" "0" read prior)).bind
  (fun result => Wire.readLine result.2)

theorem issued_bytes :
    lineResult = some (.full .issued 1 1 false [⟨"x",0,"b"⟩]
      (some ⟨"a",0,0,.guest (.read "x")⟩)) := by decide +kernel

theorem frozen_after_loss :
    isFrozen (Supervisor.execute setup blocked).stage = true := by decide +kernel

theorem recovery_impossible (rest : List Signal) :
    Supervisor.execute setup (blocked ++ rest) = Supervisor.execute setup blocked := by
  obtain ⟨r,_,_,_,_,_,ok,_⟩ := Wire.measured_boot boots
  have locked : (Supervisor.execute setup blocked).stage = .frozen := by
    have failed := frozen_after_loss
    cases phase : (Supervisor.execute setup blocked).stage <;> simp [phase,isFrozen] at failed ⊢
  exact Supervisor.frozen ok locked rest

def clientReadPacket := r#"{"id":1,"revision":0,"action":{"op":"read","key":"x"}}"#
def clientPushPacket := r#"{"id":1,"revision":0,"action":{"op":"push","branch":"main","force":false}}"#
def clientDupKeyPacket := r#"{"id":1,"i\u0064":1,"revision":0,"action":{"op":"read","key":"x"}}"#

def clientReadWire := packet "prepare" "0" read prior
def clientPushWire := packet "prepare" "0" push prior

theorem client_envelope_witness :
    Client.check ⟨0,1,0,clientReadPacket,clientReadWire⟩ = true ∧
    Client.check ⟨0,2,0,clientReadPacket,clientReadWire⟩ = false ∧
    Client.check ⟨0,1,256,clientReadPacket,clientReadWire⟩ = false ∧
    Client.check ⟨0,1,0,clientPushPacket,clientPushWire⟩ = false ∧
    Client.check ⟨0,1,0,clientDupKeyPacket,clientReadWire⟩ = false := by
  decide +kernel

end AgentGuard.L1.Runtime.Witness
