import AgentGuard.L1.External.Control

/-!
Input to the first validator. The trusted capture port supplies the old page,
the connection, original ingress, observation and registration independently
of the proposal. Each image is a literal string, never a pathname.
-/
namespace AgentGuard.L1.Runtime.External.Protocol
open AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine

structure CaptureFrame where
  domain : String
  generation : Nat
  position : Nat
  handle : Nat
  old : Image
  prepared : Image
  peer : String
  port : Nat
  wire : String
  observations : Option Trial.RunData
  instruction : String

def parse (raw : String) : Option CaptureFrame := do
  let fields ← (← (Text.parse raw).toOption).getArr?.toOption
  let [.str "select-1",.str d,g,n,h,.str a,.str x,.str b,.str y,.str peer,p,
       .str wire,obs,.str cmd] := fields.toList | none
  return ⟨d,← g.getNat?.toOption,← n.getNat?.toOption,← h.getNat?.toOption,
    ⟨a,x⟩,⟨b,y⟩,peer,← p.getNat?.toOption,wire,← (Trial.parseData obs).toOption,cmd⟩

def dimensions (x : CaptureFrame) : Prop :=
  Attestation.validDigest x.domain = true ∧ Attestation.validDigest x.peer = true ∧
  Attestation.validDigest x.old.pin = true ∧ Attestation.validDigest x.prepared.pin = true ∧
  x.generation < 2^64 ∧ 0 < x.handle ∧ x.handle < 2^64 ∧ x.position < 1024 ∧
  x.wire.utf8ByteSize < 262144 ∧ x.prepared.bytes.utf8ByteSize < 1048576

instance (x) : Decidable (dimensions x) := by unfold dimensions; infer_instance

def capture (x : CaptureFrame) : Capture :=
  ⟨x.domain,BitVec.ofNat 64 x.generation,BitVec.ofNat 64 x.handle,x.wire,x.observations,true⟩

def disk (x : CaptureFrame) : Media :=
  ⟨x.position,fun i => if i = x.position+1 then x.prepared else x.old,
     some (x.peer,x.port),none⟩

def proposal (x : CaptureFrame) : Option Bid := do
  let old ← load x.old
  let next ← load x.prepared
  let a := old.history
  let b := next.history
  guard (a.scope.setup.epoch = x.domain)
  let entry ← b.entries.getLast?
  let tests ← (Trial.casesOf a.scope.suite).toOption
  let offer : Offer := ⟨b.scope.setup.epoch,x.position,entry.raw,
    b.tape.drop a.tape.length,b.objects,b.spent,b.stopped⟩
  let runId := (x.observations.map fun r => r.ticket.runId).getD ""
  let q : Gate.Request := ⟨a,x.port,x.peer,x.wire,offer,x.old.pin,x.prepared.pin,
    x.prepared.bytes,tests,runId⟩
  let .select _ _ _ _ out ← Code.readback x.instruction | none
  return ⟨x.domain,BitVec.ofNat 64 x.generation,BitVec.ofNat 64 x.position,
    BitVec.ofNat 64 x.handle,q,x.instruction,out⟩

def verified (x : CaptureFrame) (b : Bid) : Prop :=
  dimensions x ∧ b.command = x.instruction ∧
  b.request.connection = x.peer ∧ b.request.port = x.port ∧
  b.request.previous = x.old.pin ∧ b.request.next = x.prepared.pin ∧
  b.request.bytes = x.prepared.bytes ∧ wins (disk x) (capture x) b .none = true

instance (x b) : Decidable (verified x b) := by unfold verified; infer_instance

def vote (raw : String) : Bool :=
  match parse raw with
  | none => false
  | some x => match proposal x with
    | none => false
    | some b => decide (verified x b)

theorem projection (x : CaptureFrame) :
    current (disk x) = x.old ∧ (disk x).row (x.position+1) = x.prepared ∧
    (disk x).cursor = x.position ∧ (disk x).live = some (x.peer,x.port) ∧
    (disk x).pending = none := by simp [disk,current]

theorem voted {raw} (ok : vote raw = true) :
    ∃ x b, parse raw = some x ∧ proposal x = some b ∧ verified x b ∧ b.request.wire = x.wire ∧
      (∃ page, (Gate.parsePage x.prepared.bytes).toOption = some page ∧
        page.evidence = x.observations ∧ Gate.valid b.request page = true) ∧
      cas (disk x) b.request x.instruction = some (advanced (disk x) x.peer b.reply) := by
  unfold vote at ok
  split at ok
  · contradiction
  · rename_i x frame
    split at ok
    · contradiction
    · rename_i b offered
      have proof := of_decide_eq_true ok
      obtain ⟨_,cmd,peer,_,_,_,bytes,chosen⟩ := proof
      obtain ⟨_,packet,obs,issued⟩ := checked (fresh chosen).2.2.2.2
      rw [cmd,peer] at issued
      exact ⟨x,b,frame,offered,of_decide_eq_true ok,packet.symm,by rw [← bytes]; exact obs,issued⟩

/-- On readback the entire frozen value is the vote. An affirmative bit
or a digest by itself cannot be replayed as a vote for another frame. -/
def answer (raw : String) : String := if vote raw then "A " ++ raw else "deny"

theorem exact_answer {raw other} (h : answer raw = "A " ++ other) :
    raw = other ∧ vote raw = true := by
  unfold answer at h
  split at h
  · rename_i ok
    exact ⟨by simpa using h,ok⟩
  · have eq := congrArg (fun s => s.toList.head?) h
    simp at eq

end AgentGuard.L1.Runtime.External.Protocol
