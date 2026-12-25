import AgentGuard.L1.Audit

/-!
The strict, read-only certification path. This additionally checks the
original pin and the *last raw row*, and requires replay to end at exactly
that Stop time. Comparing a policy after the fact cannot create a seal.
-/
namespace AgentGuard.L1.Seal
open AgentGuard.Protocol Monitor

def finalStop (j : Json) : Option Nat := do
  let row ← (← Trail.rows j).head?
  let kind ← ((row.getObjVal? "kind").bind Json.getStr?).toOption
  guard (kind = "check")
  for key in ["allow","l1Stop","l1Sealed"] do
    guard ((← ((row.getObjVal? key).bind Json.getBool?).toOption) = true)
  let c ← ((row.getObjVal? "call").bind Codec.call).toOption
  guard (c = stopCall c.ts)
  return c.ts

def Matches (j : Json) (d : Audit.Log) (i : Codec.Input) (v : Interface.Version) : Prop :=
  d.head = some v.head ∧ d.policy = v.policy ∧ d.pin = some i.reference ∧
  (Codec.reference j).toOption = d.pin ∧ i.next = none ∧
  Policy.install i.source i.reference i.loaded i.wire = some d.rules

instance (j d i v) : Decidable (Matches j d i v) := by
  unfold Matches
  infer_instance

def inspect (j : Json) : Json :=
  match Audit.checked j, View.version j, finalStop j with
  | some (d,i), .ok v, some now =>
    if Matches j d i v then
      match Driver.recover d.rules i.journal with
      | some s =>
        if s.phase = .stopped now then View.render (Interface.snapshot v d.rules s)
        else View.refused
      | none => View.refused
    else View.refused
  | _,_,_ => View.refused

theorem verified {j} (ok : (inspect j).getObjVal? "ok" = .ok (.bool true)) :
    ∃ d i v now s, Audit.read j = .ok d ∧ Codec.parse j = .ok i ∧ Audit.Agrees j d i ∧
    View.version j = .ok v ∧ finalStop j = some now ∧ Matches j d i v ∧
    Driver.recover d.rules i.journal = some s ∧ s.phase = .stopped now ∧
    inspect j = View.render (Interface.snapshot v d.rules s) := by
  unfold inspect at ok ⊢
  split at ok
  · rename_i d i v now checked version last
    split at ok
    · rename_i matched
      split at ok
      · rename_i s replay
        split at ok
        · rename_i stopped
          obtain ⟨header,parsed,same⟩ := Audit.agrees checked
          exact ⟨d,i,v,now,s,header,parsed,same,version,last,matched,replay,stopped,
            by simp [matched,stopped]⟩
        · cases ok
      · cases ok
    · cases ok
  · cases ok

theorem no_authority (j : Json) : (inspect j).getObjVal? "issued" ≠ .ok (.bool true) := by
  unfold inspect
  split
  · split
    · split
      · split <;> intro bad <;> contradiction
      · intro bad; contradiction
    · intro bad; contradiction
  · intro bad; contradiction

end AgentGuard.L1.Seal
