import AgentGuard.L1.External.Registry

/-! Composition from every selected successor back to the admitted
predecessor, the two real input frames and the drain in between. No claim
that a compromised desktop displays or understands the returned bytes. -/
namespace AgentGuard.L1.Runtime.External.EndToEnd
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine
open Mediation Mediation.Gateway Host
open AgentGuard.L1.Runtime.External.Registry

theorem uninterrupted {r : Registry.Run} {j i : Nat} {peer} (le : j ≤ i)
    (connected : ∀ n, j ≤ n → n ≤ i → (device r n).store.live = some peer) :
    (device r j).epoch = (device r i).epoch := by
  induction le with
  | refl => rfl
  | @step n le ih =>
    rw [ih (fun k a b => connected k a (Nat.le_succ_of_le b))]
    have chan := connected (n+1) (Nat.le_succ_of_le le) (Nat.le_refl _)
    rw [device] at chan ⊢
    cases h : r.choose n (device r n) with
    | rotate => rw [h] at chan; contradiction
    | receive => simp only [advance]; split <;> rfl
    | _ => rfl

theorem delivered {r i peer} (h : Effects.event (asSystem r) i = .send peer) :
    ∃ f, event r i = .receive f ∧ live r.domain (device r i) f ∧ f.input = .send peer := by
  change lower r.domain (device r i) (event r i) = _ at h
  cases eq : event r i with
  | receive f =>
    rw [eq,lower] at h
    split at h
    · exact ⟨f,rfl,by assumption,h⟩
    · contradiction
  | _ => rw [eq,lower] at h; contradiction

theorem every_object {r : Registry.Run} {i : Nat} {new : Object} (after : new ∈ files r (i+1)) :
    ∃ old ∈ files r i, new.key = old.key ∧
    (new = old ∨
      (Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
      ∃ j k fw fr fd c b f rc rb rf out reply pkt,
        j < k ∧ k < i ∧
        event r i = .receive fw ∧ event r j = .receive fr ∧ event r k = .receive fd ∧
        live r.domain (device r i) fw ∧ live r.domain (device r j) fr ∧
        live r.domain (device r k) fd ∧
        fw.input = .propose c b f ∧ fr.input = .propose rc rb rf ∧
        fd.input = .send rb.request.connection ∧
        fw.image = A64.bytes ∧ fr.image = A64.bytes ∧
        c.packet = b.request.wire ∧ rc.packet = rb.request.wire ∧
        b.request.connection = rb.request.connection ∧ rb.request.port = b.request.port ∧
        (device r j).epoch = (device r i).epoch ∧
        (∀ n, j ≤ n → n ≤ i →
          (device r n).store.live = some (b.request.connection,b.request.port)) ∧
        Mount.packet rc.packet = some pkt ∧ pkt.action = .read old.key ∧ old ∈ files r j ∧
        drain (device r k).store rb.request.connection = some ((device r (k+1)).store,out) ∧
        Delivery.parse out = some reply ∧ reply.ok = true ∧
        reply.result = .file old.key old.version (Lineage.bytes old))) := by
  rw [Registry.view] at after
  have observed := after
  rw [Effects.visible_eq] at observed
  obtain ⟨old,before,key,_⟩ := total_coverage observed
  rw [← Effects.visible_eq] at before
  refine ⟨old,by rw [Registry.view]; exact before,key,?_⟩
  by_cases same : new = old
  · exact .inl same
  obtain ⟨safe,ver,j,k,c,b,f,rc,rb,rf,out,reply,pkt,jk,ki,w,read,flush,packet,
      readPacket,conn,port,channel,raw,action,mem,release,parsed,ok,body⟩ :=
    Effects.original_read before after key same
  obtain ⟨fw,writeEvent,lw,iw,_,_,binW,_⟩ := received (r:=r) w
  obtain ⟨fr,readEvent,lr,ir,_,_,binR,_⟩ := received (r:=r) read
  obtain ⟨fd,sendEvent,ld,id⟩ := delivered (r:=r) flush
  have chan : ∀ n, j ≤ n → n ≤ i →
      (device r n).store.live = some (b.request.connection,b.request.port) :=
    fun n a z => by rw [Registry.simulates]; exact channel n a z
  exact .inr ⟨safe,ver,j,k,fw,fr,fd,c,b,f,rc,rb,rf,out,reply,pkt,jk,ki,
    writeEvent,readEvent,sendEvent,lw,lr,ld,iw,ir,id,binW,binR,packet,readPacket,conn,port,
    uninterrupted (Nat.le_of_lt (Nat.lt_trans jk ki)) chan,chan,raw,action,
    by rw [Registry.view]; exact mem,by rw [Registry.simulates,Registry.simulates]; exact release,parsed,ok,body⟩

end AgentGuard.L1.Runtime.External.EndToEnd
