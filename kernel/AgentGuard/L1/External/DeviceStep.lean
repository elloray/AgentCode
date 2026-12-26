import AgentGuard.L1.External.Permit
import AgentGuard.L1.External.EndToEnd
import AgentGuard.L1.External.Control

/-!
Refinement of the actual 44 byte selector and all control events. A faulty
linker, failed execution, truncated register and zero handle cannot advance
the cursor. The representation map to the shorter comparison removes the
entry/return convention after proving it equivalent.
-/
namespace AgentGuard.L1.Runtime.External.DeviceStep
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner AgentGuard.L1.Runtime.Owner.Machine
open Registry Control
open Mediation Mediation.Gateway Host

def key : Effects.Input → Bool
  | .propose c _ _ => decide (c.handle ≠ 0)
  | _ => true

def project (f : Registry.Frame) : Registry.Frame := {f with image := A64.bytes, normal := true}

def measured (f : Registry.Frame) : Prop :=
  f.image = Permit.image ∧ f.normal = true ∧ key f.input = true

instance (f) : Decidable (measured f) := by unfold measured; infer_instance

def lower : Op → Op
  | .receive f => if measured f then .receive (project f) else .restoreDesktop ""
  | .rotate on => .rotate on
  | .restoreDesktop text => .restoreDesktop text

def execute (s : Media) (f : Registry.Frame) : Media :=
  match f.input with
  | .propose c b fault =>
    if Permit.allow f.image f.normal (regs s c b (pair (check s c b) fault)) then
      advanced s b.request.connection b.reply
    else s
  | other => if f.image = Permit.image ∧ f.normal = true then Effects.applyStore s other else s

def advance (domain : String) (s : Device) : Op → Device
  | .receive f =>
    if Registry.live domain s (project f) then {s with store := execute s.store f} else s
  | .rotate on => ⟨s.epoch + 1,on,crash s.store⟩
  | .restoreDesktop _ => s

theorem primitive (f : Registry.Frame) (s : Media) :
    execute s f = if measured f then Effects.applyStore s f.input else s := by
  cases h : f.input with
  | propose c b fault =>
    simp only [execute,h,Permit.refines,measured,key,decide_eq_true_eq,Effects.applyStore,wins]
    split <;> split <;> simp_all
  | _ => simp [execute,h,measured,key]

theorem refines (domain s op) :
    advance domain s op = Registry.advance domain s (lower op) := by
  cases op with
  | receive f =>
    have eq : Binary.mediated A64.bytes true s.store f.input = Effects.applyStore s.store f.input := by
      rw [Binary.refinement]
      cases f.input <;> simp [Binary.filterEvent]
    by_cases ok : measured f
    · simp [advance,lower,ok,Registry.advance,primitive,project,eq]
    · simp [advance,lower,ok,Registry.advance,primitive]
  | _ => rfl

theorem failed {f} (bad : ¬ measured f) (domain s) :
    advance domain s (.receive f) = s := by
  rw [refines]
  simp [lower,bad,Registry.advance]

theorem issued {α : Type} {m : Topology.Dynamics α} {bad es}
    (c : Coverage m bad es) (ok : certified es = true)
    {s : Media} {cap : Capture} {b : Bid} {normal : Bool} {bin : List UInt8}
    (votes : Bool → Option Stamp)
    (wrong : ∀ i, votes i ≠ check s cap b → owned c (.voter i))
    (allCauses : (∃ x, owned c (.critical x)) ∨
      Permit.allow bin normal (regs s cap b (votes false,votes true)) = true) :
    bin = Permit.image ∧ normal = true ∧ cap.handle ≠ 0 ∧ cap.packet = b.request.wire ∧
    cap.active = true ∧ s.cursor = b.sequence.toNat ∧
    cas s b.request b.command = some (advanced s b.request.connection b.reply) := by
  rcases allCauses with ⟨x,raw⟩|approved
  · exact False.elim (protected_asset c ok x raw)
  obtain ⟨f,same⟩ := one_correct c ok votes (check s cap b) wrong
  rw [same] at approved
  obtain ⟨image,returned,key,picked⟩ := Permit.refines.mp approved
  obtain ⟨_,seq,_,active,decision⟩ := fresh (f:=f) picked
  exact ⟨image,returned,key,(checked decision).2.1,active,seq,sound (f:=f) picked⟩

def abstractRun (r : Registry.Run) : Registry.Run :=
  {r with choose := fun n s => lower (r.choose n s)}

def state (r : Registry.Run) : Nat → Device
  | 0 => ⟨0,true,Machine.initial r.seed.image⟩
  | n+1 => advance r.domain (state r n) (r.choose n (state r n))

theorem simulates (r n) : state r n = device (abstractRun r) n := by
  induction n with
  | zero => rfl
  | succ n ih => rw [state,ih,refines]; rfl

theorem retained (r : Registry.Run) {i j} (le : i ≤ j) :
    Retains (state r i).store (state r j).store ∧
    ∃ p, load (current (state r j).store) = some p ∧ Chain.check p.history = true ∧
      p.history.spent ≤ 100 ∧ p.history.entries.length = (state r j).store.cursor := by
  rw [simulates,simulates]
  exact durable_and_bounded _ le

theorem lifted {r n f} (step : event (abstractRun r) n = .receive f) :
    ∃ raw, r.choose n (state r n) = .receive raw ∧ measured raw ∧ project raw = f := by
  rw [simulates]
  change lower (r.choose n (device (abstractRun r) n)) = .receive f at step
  cases e : r.choose n (device (abstractRun r) n) with
  | receive g =>
    rw [e,lower] at step
    split at step
    · exact ⟨g,rfl,by assumption,Op.receive.inj step⟩
    · contradiction
  | _ => rw [e,lower] at step; contradiction

def selected (r : Registry.Run) (n) := objects (current (state r n).store)

theorem view (r n) : selected r n = Registry.files (abstractRun r) n := by
  rw [selected,simulates]; rfl

theorem protectedKey {r : Registry.Run} {o : Object} (h : o ∈ selected r 0)
    (key : Names.reserved o.key = true) (n) :
    o ∈ selected r n ∧ ∀ x ∈ selected r n, x.key.toLower = o.key.toLower → x = o := by
  rw [view] at h ⊢
  exact preserved h key n

/-- Every visible change has a read, a one-use release, and a write on
the same active connection in one epoch. All three are trace events of the
44-byte implementation, including in adaptive runs with other failures. -/
theorem every_object {r : Registry.Run} {i} {new : Object} (after : new ∈ selected r (i+1)) :
    ∃ old ∈ selected r i, new.key = old.key ∧
    (new = old ∨
      (Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
      ∃ j k w r₀ d c b f rc rb rf out reply pkt,
        j < k ∧ k < i ∧ r.choose i (state r i) = .receive w ∧
        r.choose j (state r j) = .receive r₀ ∧ r.choose k (state r k) = .receive d ∧
        measured w ∧ measured r₀ ∧ measured d ∧
        w.input = .propose c b f ∧ r₀.input = .propose rc rb rf ∧
        d.input = .send rb.request.connection ∧ w.domain = r.domain ∧
        w.generation.toNat = (state r i).epoch ∧ (state r i).enabled = true ∧
        c.packet = b.request.wire ∧ rc.packet = rb.request.wire ∧
        (state r j).epoch = (state r i).epoch ∧ b.request.connection = rb.request.connection ∧
        rb.request.port = b.request.port ∧
        (∀ n, j ≤ n → n ≤ i →
          (state r n).store.live = some (b.request.connection,b.request.port)) ∧
        Mount.packet rc.packet = some pkt ∧ pkt.action = .read old.key ∧ old ∈ selected r j ∧
        drain (state r k).store rb.request.connection = some ((state r (k+1)).store,out) ∧
        Delivery.parse out = some reply ∧ reply.ok = true ∧
        reply.result = .file old.key old.version (Lineage.bytes old))) := by
  rw [view] at after
  obtain ⟨old,mem,k,eq|change⟩ := EndToEnd.every_object after
  · exact ⟨old,by rw [view]; exact mem,k,.inl eq⟩
  obtain ⟨safe,v,j,n,fw,fr,fd,c,b,f,rc,rb,rf,out,reply,pkt,lt,lt',ws,rs,ds,
    liveW,_,_,wi,ri,di,_,_,q,qr,conn,port,gen,live,raw,act,obj,sent,got,ok,val⟩ := change
  obtain ⟨w,sw,mw,rfl⟩ := lifted ws
  obtain ⟨r₀,sr,mr,rfl⟩ := lifted rs
  obtain ⟨d,sd,md,rfl⟩ := lifted ds
  refine ⟨old,by rw [view]; exact mem,k,.inr ⟨safe,v,j,n,w,r₀,d,c,b,f,rc,rb,rf,
    out,reply,pkt,lt,lt',sw,sr,sd,mw,mr,md,wi,ri,di,liveW.2.1,?_,?_,q,qr,?_,conn,
    port,?_,raw,act,?_,?_,got,ok,val⟩⟩
  · rw [simulates]; exact liveW.2.2.1
  · rw [simulates]; exact liveW.1
  · rw [simulates,simulates]; exact gen
  · intro l a z; rw [simulates]; exact live l a z
  · rw [view]; exact obj
  · rw [simulates,simulates]; exact sent

end AgentGuard.L1.Runtime.External.DeviceStep
