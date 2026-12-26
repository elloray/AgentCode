import AgentGuard.L1.Runtime.OwnerTrace

/-!
Preservation for *all* slots, not just for pairs already supplied to the
change theorem. A write must also be preceded by the matching release of
the original read reply. Release is the owner's consumption of its output
token for this peer. It does not assert that a person saw the text.
-/
namespace AgentGuard.L1.Runtime.Owner.Machine
open Mediation hiding Disk
open Mediation.Gateway hiding move start
open Host Slot

theorem snapshot_at (r : Execution) (i : Nat) :
    ∃ u, visible r i = snapshot r.first.history.scope.setup u := by
  obtain ⟨_,u,_,_,_,_,_,_,_,_,files,_⟩ := Chain.checked (refinement r i).accepted
  have scope : ((trace r).disk i).control.head.scope = r.first.history.scope :=
    (extends_to (toRun (trace r)) (Nat.zero_le i)).1
  rw [scope] at files
  exact ⟨u,by rw [view_eq,(aligned (trace r) i).2,files]⟩

theorem fixed_inventory (r : Execution) (i : Nat) :
    (visible r i).map Object.key = r.first.history.scope.setup.keys ∧
    ((visible r i).map (fun o => o.key.toLower)).Nodup := by
  obtain ⟨u,eq⟩ := snapshot_at r i
  have keys : (visible r i).map Object.key = r.first.history.scope.setup.keys := by
    rw [eq,snapshot,List.map_map]
    exact List.map_id _
  obtain ⟨_,_,_,_,valid,_⟩ := Chain.checked r.accepted
  have h := Setup.accepted valid
  simp only [Names.accepted,Bool.and_eq_true,decide_eq_true_eq] at h
  have nodup := h.1.1
  rw [← keys,List.map_map] at nodup
  exact ⟨keys,nodup⟩

theorem registered {r : Execution} {j : Nat} {o : Object} (mem : o ∈ visible r j) (i : Nat) :
    ∃ x ∈ visible r i, x.key = o.key ∧ ∀ y ∈ visible r i, y.key.toLower = o.key.toLower → y = x := by
  obtain ⟨u,eq⟩ := snapshot_at r i
  have member : o.key ∈ r.first.history.scope.setup.keys := by
    rw [← (fixed_inventory r j).1]
    exact List.mem_map.mpr ⟨o,mem,rfl⟩
  rw [eq]
  refine ⟨objectAt u.gate.items.files o.key,List.mem_map.mpr ⟨_,member,rfl⟩,rfl,?_⟩
  intro y m same
  obtain ⟨k,inside,rfl⟩ := List.mem_map.mp m
  obtain ⟨_,_,_,_,valid,_⟩ := Chain.checked r.accepted
  rw [Names.no_path_alias (Setup.accepted valid) inside member same]

theorem protected_forever {r : Execution} {old : Object} (mem : old ∈ visible r 0)
    (protectedKey : Names.reserved old.key = true) (i : Nat) :
    old ∈ visible r i ∧ ∀ x ∈ visible r i, x.key.toLower = old.key.toLower → x = old := by
  have stable : old ∈ visible r i := by
    induction i with
    | zero => exact mem
    | succ i ih =>
      obtain ⟨new,found,key,_⟩ := registered mem (i+1)
      by_cases diff : new = old
      · exact diff ▸ found
      · have openKey := (no_bypass ih found key diff).1
        rw [protectedKey] at openKey
        contradiction
  obtain ⟨x,_,_,unique⟩ := registered mem i
  exact ⟨stable,fun y hy same => (unique y hy same).trans (unique old stable rfl).symm⟩

/-- While connected a nonempty mailbox can be drained, but cannot be
silently discarded, replaced with a different response or skipped. -/
theorem pending_step {r : Execution} {i peer out}
    (pending : (media r i).pending = some (peer,out))
    (live : (trace r).action i ≠ .openPort ∧ (trace r).action i ≠ .crash) :
    (media r (i+1)).pending = some (peer,out) ∨
    (r.events i = .deliver peer ∧ drain (media r i) peer = some (media r (i+1),out)) := by
  change abstractOp (media r i) (r.events i) ≠ .openPort ∧
    abstractOp (media r i) (r.events i) ≠ .crash at live
  rw [media]
  cases ev : r.events i with
  | openPeer => simp [ev,abstractOp] at live
  | close => simp [ev,abstractOp] at live
  | prepare | wait => exact .inl pending
  | commit q cmd =>
    cases h : cas (media r i) q cmd with
    | none => exact .inl (by simp [step,h,pending])
    | some t =>
      have empty := (cas_only h).1.2.1
      rw [pending] at empty
      contradiction
  | deliver conn =>
    cases h : drain (media r i) conn with
    | none => exact .inl (by simp [step,h,pending])
    | some pair =>
      have actual := h
      simp [drain,pending] at actual
      obtain ⟨⟨rfl,_⟩,rfl⟩ := actual
      exact .inr ⟨rfl,by simp [step,h]⟩

theorem must_drain {r : Execution} {j i peer out} (le : j ≤ i)
    (pending : (media r j).pending = some (peer,out)) (empty : (media r i).pending = none)
    (live : ∀ k, j ≤ k → k < i → (trace r).action k ≠ .openPort ∧ (trace r).action k ≠ .crash) :
    ∃ k, j ≤ k ∧ k < i ∧ r.events k = .deliver peer ∧
      drain (media r k) peer = some (media r (k+1),out) := by
  apply Classical.byContradiction
  intro no
  have still : ∀ k, j ≤ k → k ≤ i → (media r k).pending = some (peer,out) := by
    intro k lo
    induction lo with
    | refl => exact fun _ => pending
    | @step n le ih =>
      intro hi
      rcases pending_step (ih (by omega)) (live n le hi) with next | sent
      · exact next
      · exact (no ⟨n,le,hi,sent⟩).elim
  have h := still i le (Nat.le_refl i)
  rw [empty] at h
  contradiction

/-- A read of an existing slot or vacancy can release exactly the prior
contents, including the version and the canonical absent representation. -/
theorem read_output {r : Execution} {j : Nat} {q cmd t packet old page out}
    (commit : cas (media r j) q cmd = some t)
    (got : Mount.packet q.wire = some packet)
    (read : packet.action = .read old.key) (mem : old ∈ visible r j)
    (ok : Code.release (Gate.observed q page) = some out) :
    ∃ reply, Delivery.parse out = some reply ∧ Code.render reply = some out ∧
      reply.id = packet.id ∧ reply.ok = true ∧
      reply.result = .file old.key old.version (Lineage.bytes old) := by
  obtain ⟨prior,_,_⟩ := genesis_scope commit
  obtain ⟨reply,_,checked,bytes,decoded⟩ := Code.release_only ok
  obtain ⟨_,p,_,raw,_,_,_,id,yes,_,_,view⟩ := Delivery.bound checked
  obtain rfl : p = packet := Option.some.inj (raw.symm.trans got)
  refine ⟨reply,decoded,bytes,id,yes,?_⟩
  cases result : reply.result <;> simp only [result,read,Delivery.reflects] at view <;> try contradiction
  rename_i name ver data
  obtain ⟨same,present,inside⟩ := of_decide_eq_true view
  subst name
  change (⟨old.key,ver,data.getD Workspace.vacant⟩ : Object) ∈ q.prior.objects at inside
  have eq : visible r j = q.prior.objects := by rw [view_eq,(aligned (trace r) j).2,prior]
  rw [← eq] at inside
  obtain ⟨u,files⟩ := snapshot_at r j
  have record := Serial.same_record files mem inside rfl
  have version := congrArg Object.version record
  have text := congrArg Object.text record
  dsimp only at version text
  cases data <;> simp [Lineage.bytes,version,text] at present ⊢
  assumption

/-- An accepted read in a log alone is insufficient. Arbitrary attempts
to skip delivery cannot result in a new visible version on the channel. -/
theorem read_before_change {r : Execution} {i : Nat} {old new : Object}
    (before : old ∈ visible r i) (after : new ∈ visible r (i+1))
    (key : new.key = old.key) (diff : new ≠ old) :
    ∃ j k q cmd earlier proof packet out reply,
      j < k ∧ k < i ∧ r.events j = .commit earlier proof ∧ r.events k = .deliver earlier.connection ∧
      r.events i = .commit q cmd ∧ q.connection = earlier.connection ∧ earlier.port = q.port ∧
      (∀ n, j ≤ n → n ≤ i → (media r n).live = some (q.connection,q.port)) ∧
      Mount.packet earlier.wire = some packet ∧ packet.action = .read old.key ∧
      old ∈ visible r j ∧ drain (media r k) earlier.connection = some (media r (k+1),out) ∧
      Delivery.parse out = some reply ∧ Code.render reply = some out ∧
      reply.id = packet.id ∧ reply.ok = true ∧
      reply.result = .file old.key old.version (Lineage.bytes old) := by
  obtain ⟨_,_,_,j,q,cmd,earlier,proof,packet,lt,write,read,same,port,raw,action,prior,whole,live,last,first⟩ :=
    no_bypass before after key diff
  obtain ⟨_,page,out,_,_,released,issued,_⟩ := cas_only first
  have pending : (media r (j+1)).pending = some (earlier.connection,out) := by rw [issued]; rfl
  obtain ⟨k,lo,hi,event,sent⟩ := must_drain lt pending (cas_only last).1.2.1
    (fun n a b => whole n (by omega) b)
  obtain ⟨reply,details⟩ := read_output first raw action prior released
  exact ⟨j,k,q,cmd,earlier,proof,packet,out,reply,lo,hi,read,event,write,same,port,live,
    raw,action,prior,sent,details⟩

/-- Every visible successor belongs to a preexisting slot. New names,
vacancies and renames cannot escape the read-before-change theorem. -/
theorem total_coverage {r : Execution} {i : Nat} {next : Object}
    (mem : next ∈ visible r (i+1)) :
    ∃ prior ∈ visible r i, next.key = prior.key ∧
      (next = prior ∨ (Names.reserved prior.key = false ∧ next.version = prior.version + 1 ∧
        ∃ k peer out reply, k < i ∧ r.events k = .deliver peer ∧
          drain (media r k) peer = some (media r (k+1),out) ∧ Delivery.parse out = some reply ∧
          reply.ok = true ∧ reply.result = .file prior.key prior.version (Lineage.bytes prior))) := by
  obtain ⟨prior,before,key,_⟩ := registered mem i
  refine ⟨prior,before,key.symm,?_⟩
  by_cases same : next = prior
  · exact .inl same
  obtain ⟨safe,version,_⟩ := no_bypass before mem key.symm same
  obtain ⟨_,k,_,_,earlier,_,_,out,reply,_,lt,_,drained,_,_,_,_,_,_,_,sent,parsed,_,_,ok,body⟩ :=
    read_before_change before mem key.symm same
  exact .inr ⟨safe,version,k,earlier.connection,out,reply,lt,drained,sent,parsed,ok,body⟩

end AgentGuard.L1.Runtime.Owner.Machine
