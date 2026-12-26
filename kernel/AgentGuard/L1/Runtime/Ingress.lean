import AgentGuard.L1.Runtime.Owner

/-! No ledger-only read: reconstruct both original ingress events and
the live connection between them. The assumption is the typed primitive
trace, including its initial state and its complete authority semantics. -/
namespace AgentGuard.L1.Runtime.Owner.Slot
open Mediation Mediation.Gateway Host

theorem crossing {t : Trace} {k last : Nat} (gt : k < (t.disk last).current) :
    ∃ i, i < last ∧ (t.disk i).current = k ∧ (t.disk (i+1)).current = k+1 := by
  induction last with
  | zero => rw [t.genesis.1,t.empty] at gt; simp at gt
  | succ n ih =>
    by_cases earlier : k < (t.disk n).current
    · obtain ⟨i,lt,a,b⟩ := ih earlier
      exact ⟨i,Nat.lt_succ_of_lt lt,a,b⟩
    · have bump : (t.disk (n+1)).current ≤ (t.disk n).current+1 := by
        rw [follows t n]
        cases t.action n with
        | flip p wire o test => simp only [move]; split <;> simp
        | _ => exact Nat.le_succ _
      exact ⟨n,Nat.lt_succ_self n,by omega,by omega⟩

theorem installed {t : Trace} {i} (diff : (t.disk (i+1)).current ≠ (t.disk i).current) :
    ∃ p wire o test, t.action i = .flip p wire o test ∧
      (t.disk i).control.channel = some p ∧ wire = o.raw ∧
      (t.disk (i+1)).control.head.entries =
        (t.disk i).control.head.entries ++ [entry (t.disk i).control.head p o test] := by
  rw [follows t i] at diff ⊢
  cases op : t.action i with
  | flip p wire o test =>
    rw [op] at diff
    simp only [move] at diff ⊢
    split at diff
    · rename_i yes
      obtain ⟨bind,ok⟩ := Bool.and_eq_true_iff.mp yes
      have peer := (of_decide_eq_true (Bool.and_eq_true_iff.mp ok).1).1
      rw [ite_eq_left yes]
      exact ⟨p,wire,o,test,rfl,peer,(of_decide_eq_true bind).1,rfl⟩
    · exact (diff rfl).elim
  | _ => rw [op] at diff; exact (diff rfl).elim

/-- Each position in the successful transcript has its own earlier
actual flip, and its wire came from the live peer on that flip. -/
theorem ingress {t : Trace} {n : Nat} {xs e ys}
    (cut : (t.disk n).control.head.entries = xs ++ e :: ys) :
    ∃ i o test, i < n ∧ (t.disk i).current = xs.length ∧
      (t.disk i).control.head.entries = xs ∧
      (t.disk (i+1)).control.head.entries = xs ++ [e] ∧
      t.action i = .flip e.port e.raw o test ∧ e.raw = o.raw ∧
      (t.disk i).control.channel = some e.port := by
  have gt : xs.length < (t.disk n).current := by
    rw [(aligned t n).1,cut,List.length_append,List.length_cons]; omega
  obtain ⟨i,lt,pos,next⟩ := crossing gt
  obtain ⟨p,wire,o,test,act,peer,raw,app⟩ := installed (t := t) (i := i) (by omega)
  obtain ⟨tail,all⟩ := (extends_to (toRun t) lt).2
  change (t.disk (i+1)).control.head.entries ++ tail = (t.disk n).control.head.entries at all
  rw [app,cut,List.append_assoc,List.singleton_append] at all
  have n' := (aligned t i).1.symm.trans pos
  have left := List.append_inj_left all n'
  have right := (List.cons.inj (List.append_inj_right all n')).1
  subst e
  exact ⟨i,o,test,lt,pos,left,by rwa [← left],by rw [act,raw]; rfl,rfl,peer⟩

theorem longer (t : Trace) (i : Nat) :
    (t.disk i).control.head.tape.length ≤ (t.disk (i+1)).control.head.tape.length := by
  rw [follows t i,simulates]
  cases project (t.disk i) (t.action i) with
  | submit p o test =>
    simp only [tick,accept]; split <;> simp [candidate]
  | _ => exact Nat.le_refl _

theorem before_channel (t : Trace) (i p : Nat)
    (after : (t.disk (i+1)).control.channel = some p)
    (later : p < (t.disk i).control.head.tape.length) :
    (t.disk i).control.channel = some p ∧ t.action i ≠ .openPort ∧ t.action i ≠ .crash := by
  rw [follows t i] at after
  cases op : t.action i with
  | openPort =>
    rw [op] at after
    have eq : (t.disk i).control.head.tape.length = p := Option.some.inj after
    omega
  | crash => rw [op] at after; contradiction
  | pause | stage _ =>
    rw [op] at after
    exact ⟨after,by simp,by simp⟩
  | flip p wire o test =>
    rw [op] at after
    simp only [move] at after
    split at after <;> exact ⟨after,by simp,by simp⟩

theorem uninterrupted (t : Trace) {j i p : Nat}
    (lt : j < i) (bound : p < (t.disk (j+1)).control.head.tape.length)
    (last : (t.disk i).control.channel = some p) :
    ∀ k, j < k → k < i →
      (t.disk k).control.channel = some p ∧ t.action k ≠ .openPort ∧ t.action k ≠ .crash := by
  induction i with
  | zero => omega
  | succ i ih =>
    intro k lower upper
    have longer' : ∀ n : Nat, j < n → p < (t.disk n).control.head.tape.length := by
      intro n le
      induction le with
      | refl => exact bound
      | step _ prev => exact Nat.lt_of_lt_of_le prev (longer ..)
    have earlier := before_channel t i p last (longer' i (by omega))
    by_cases eq : k = i
    · subst k; exact earlier
    · exact ih (by omega) earlier.1 k lower (by omega)

/-- A read recorded before a change must correspond to an earlier
actual ingress. There can be no intervening open or disconnect. This
says nothing about whether the recipient understood the returned file. -/
theorem earlier_ingress {t : Trace} {i : Nat} {old new} (diff : Delta t i old new) :
    ∃ p wire worker report j raw earlier test packet,
      t.action i = .flip p wire worker report ∧ worker.raw = wire ∧
      j < i ∧ t.action j = .flip p raw earlier test ∧ earlier.raw = raw ∧
      Mount.packet raw = some packet ∧ packet.action = .read old.key ∧
      old ∈ selected (t.disk j) ∧ (t.disk j).control.channel = some p ∧
      (t.disk i).control.channel = some p ∧
      ∀ k, j < k → k < i →
        (t.disk k).control.channel = some p ∧ t.action k ≠ .openPort ∧ t.action k ≠ .crash := by
  obtain ⟨p,wire,o,test,op,wire_eq,peer,_,_,_,append,_⟩ := physical_source diff
  let r := toRun t
  have prior := seen r i (lift_delta diff).before
  have post := seen r (i+1) (lift_delta diff).after
  have scope : (t.disk (i+1)).control.head.scope = (t.disk i).control.head.scope :=
    (extends_to r (Nat.le_succ i)).1
  change Lineage.observed (t.disk i).control.head.scope (t.disk i).control.head.entries old at prior
  change Lineage.observed (t.disk (i+1)).control.head.scope (t.disk (i+1)).control.head.entries new at post
  rw [← scope] at prior
  rw [append] at post
  obtain ⟨_,_,read,_⟩ := Lineage.explained (checked r (i+1)) (ys := []) append prior post diff.key diff.delta
  obtain ⟨xs,e,ys,a,cut,same,parsed,act,obs,_⟩ := read
  change e.port = p at same
  obtain ⟨j,worker,report,lt,_,start,finish,earlier,raw,channel⟩ := ingress (t := t) (n := i) cut
  have was : old ∈ selected (t.disk j) := by
    obtain ⟨s,start',obj⟩ := obs
    obtain ⟨u,_,go,_,_,_,_,_,files,_⟩ := Chain.checked (checked r j)
    change Chain.run (t.disk (i+1)).control.head.scope xs = some s at start'
    rw [show (t.disk (i+1)).control.head.scope = (t.disk j).control.head.scope
      from (extends_to r (Nat.le_succ_of_le (Nat.le_of_lt lt))).1,← start] at start'
    obtain rfl := Option.some.inj (go.symm.trans start')
    rw [(aligned t j).2]
    exact files ▸ obj
  have past : p < (t.disk (j+1)).control.head.tape.length := by
    obtain ⟨u,_,path,_,_,_,_,tape,_⟩ := Chain.checked (checked r (j+1))
    change Chain.run (t.disk (j+1)).control.head.scope (t.disk (j+1)).control.head.entries = some u at path
    rw [finish] at path
    obtain ⟨s,v,prefix',step,done⟩ := Chain.cut (ys := []) path
    obtain rfl : v = u := Option.some.inj done
    obtain ⟨port,_,more,_⟩ := Serial.port_step step (Serial.port_bound prefix').1
    rw [port,same] at more
    exact tape ▸ more
  rw [same] at earlier channel
  exact ⟨p,wire,o,test,j,e.raw,worker,report,a,op,wire_eq.symm,lt,earlier,raw.symm,parsed,
    act,was,channel,peer,uninterrupted t lt past peer⟩

end AgentGuard.L1.Runtime.Owner.Slot
