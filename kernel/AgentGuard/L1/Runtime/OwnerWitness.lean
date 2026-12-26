import AgentGuard.L1.Runtime.OwnerDurability
import AgentGuard.L1.Runtime.OwnerTools
import AgentGuard.L1.Runtime.OwnerSettlement

/-! Executable positive and negative witnesses on a small synthetic setup.
Observed client packets are checked independently by the acceptance suite. -/
namespace AgentGuard.L1.Runtime.Owner.Witness
open Mediation Mediation.Gateway Host

set_option Elab.async false
set_option maxHeartbeats 32000000
set_option maxRecDepth 32768

def original : List Object := [⟨"x",0,"b"⟩]

def init : Chain.History :=
  let b : Setup := ⟨"a",original,[⟨"x","c"⟩],"x",[],[]⟩
  let scope : Chain.Scope := ⟨b,"build","suite","tools","deps",1⟩
  ⟨scope,[],[],original,none,0,false⟩

def ready := Slot.move (Slot.start init) .openPort

def readOffer (n p : Nat) (raw : String) : Offer :=
  ⟨"a",n,raw,[⟨"a",n,p,.guest (.read "x")⟩],original,n+1,false⟩
def edited (n : Nat) (raw text : String) : Offer :=
  ⟨"a",n,raw,[⟨"a",n,1,.guest (.edit "x" 0 text)⟩],[⟨"x",1,text⟩],n+1,false⟩
def commit (d : Slot.Disk) (p : Nat) (o : Offer) :=
  Slot.move (Slot.move d (.stage o.objects)) (.flip p o.raw o none)

def a := commit ready 0 (readOffer 0 0 r#"{"id":1,"revision":0,"action":{"op":"read","key":"x"}}"#)
def b := Slot.move (Slot.move a .crash) .openPort
def blind := r#"{"id":1,"revision":1,"action":{"op":"edit","key":"x","version":0,"text":"c"}}"#
def c := commit b 1 (readOffer 1 1 r#"{"id":2,"revision":1,"action":{"op":"read","key":"x"}}"#)
def edit := r#"{"id":3,"revision":2,"action":{"op":"edit","key":"x","version":0,"text":"c"}}"#
def d := commit c 1 (edited 2 edit "c")

theorem started : Chain.check init = true ∧ a.current = 1 ∧ a.control.channel = some 0 := by
  decide +kernel

theorem no_inheritance : b.control.channel = some 1 ∧
    (commit b 1 (edited 1 blind "c")).current = 1 ∧
    Slot.selected (commit b 1 (edited 1 blind "c")) = original := by decide +kernel

theorem changed_once : c.current = 2 ∧ d.current = 3 ∧ Slot.selected d = [⟨"x",1,"c"⟩] ∧
    d.page 1 = original := by decide +kernel

theorem torn_or_relabelled :
    (Slot.move (Slot.move c (.stage [⟨"x",1,"c"⟩])) (.flip 1 blind (edited 2 edit "c") none)).current = 2 ∧
    (Slot.move (Slot.move c (.stage [])) (.flip 1 edit (edited 2 edit "c") none)).current = 2 := by
  decide +kernel

def alt := edited 2 r#"{"id":3,"revision":2,"action":{"op":"edit","key":"x","version":0,"text":"e"}}"# "e"

/-- Duplicating the trusted selector permits conflicting outcomes. -/
theorem fork_is_not_serial :
    d.current = 3 ∧ (commit c 1 alt).current = 3 ∧
    Slot.selected d ≠ Slot.selected (commit c 1 alt) ∧
    (commit d 1 alt).current = 3 ∧ Slot.selected (commit d 1 alt) = Slot.selected d := by decide +kernel

end AgentGuard.L1.Runtime.Owner.Witness
