import AgentGuard.L1.Runtime.HostProof

/-!
Here the trust anchor denotes the exact history it authenticates. The
storage adapter represents these values by an independently protected
digest and a chain of complete records. Faithfulness of authentication
and physical durability of the last anchor are explicit boundary premises.
-/
namespace AgentGuard.L1.Runtime.Host
open Mediation Mediation.Gateway Mediation.Gateway.Isolated

inductive Anchor where
  | ready (history : List Frame)
  | pending (parent : List Frame) (request : Frame)
  | confirmed (parent : List Frame) (last : Frame)
  deriving DecidableEq, Repr

inductive Mode where
  | resume (externalHead : Option (List Frame))
  | finalize (expectedParent : List Frame)

def approvedHead : Anchor → Mode → Option (List Frame)
  | .ready xs,.resume none => some xs
  | .ready xs,.resume (some pin) => if pin = xs then some xs else none
  | .confirmed prev last,.finalize pin => if pin = prev then some (prev ++ [last]) else none
  | _,_ => none

def recover (b : Setup) (r : Isolation) (a : Anchor) (m : Mode)
    (tape : List Frame) (observed : List Object) : Option Live := do
  let root ← approvedHead a m
  if tape = root ∧ r.valid = true ∧ b.valid = true then
    let s ← replay b tape
    if observed = snapshot b s then return s else none
  else none

theorem restored {b r a m tape observed s} (ok : recover b r a m tape observed = some s) :
    approvedHead a m = some tape ∧ r.valid = true ∧ b.valid = true ∧
    replay b tape = some s ∧ observed = snapshot b s := by
  simp only [recover,bind,Option.bind_eq_some_iff,Option.ite_none_right_eq_some,pure,
    Option.some.injEq] at ok
  obtain ⟨_,head,⟨rfl,cut,valid⟩,_,base,same,rfl⟩ := ok
  exact ⟨head,cut,valid,base,same⟩

theorem reject_unknown (b r prev req m tape now) :
    recover b r (.pending prev req) m tape now = none := by
  cases m <;> rfl

theorem no_rollback {b r a pin tape observed s}
    (ok : recover b r a (.resume (some pin)) tape observed = some s) :
    pin = tape ∧ a = .ready tape := by
  have h := (restored ok).1
  cases a <;> simp [approvedHead] at h
  obtain ⟨rfl,rfl⟩ := h
  exact ⟨rfl,rfl⟩

theorem only_confirmed {b r a pin tape observed s}
    (ok : recover b r a (.finalize pin) tape observed = some s) :
    ∃ f, a = .confirmed pin f ∧ tape = pin ++ [f] := by
  have h := (restored ok).1
  cases a <;> simp [approvedHead] at h
  obtain ⟨rfl,rfl⟩ := h
  exact ⟨_,rfl,rfl⟩

theorem replay_prefix {b xs f t} (ok : replay b (xs ++ [f]) = some t) :
    ∃ s, replay b xs = some s ∧ grant b s f = some t := by
  unfold replay at *
  rw [List.foldlM_append] at ok
  cases h : List.foldlM (grant b) (origin b) xs with
  | none => rw [h] at ok; contradiction
  | some s =>
    refine ⟨s,rfl,?_⟩
    rw [h] at ok
    simpa using ok

theorem reverseInduction {α : Type} {motive : List α → Prop} (xs : List α)
    (nil : motive []) (append_singleton : ∀ l f, motive l → motive (l ++ [f])) : motive xs := by
  suffices ∀ ys : List α, motive ys.reverse from by simpa using this xs.reverse
  intro ys
  induction ys with
  | nil => exact nil
  | cons f ys ih => rw [List.reverse_cons]; exact append_singleton _ f ih

theorem replay_exact {b xs s} (ok : replay b xs = some s) :
    Possible b.volume s.gate ∧ s.serial = xs.length ∧
    xs.map Frame.base = List.range xs.length ∧
    s.gate = (run b.volume (xs.map Frame.inlet)).gate := by
  induction xs using reverseInduction generalizing s with
  | nil =>
    have same : origin b = s := Option.some.inj ok
    rw [← same]
    exact ⟨.start,rfl,rfl,rfl⟩
  | append_singleton xs f ih =>
    obtain ⟨prior,path,g⟩ := replay_prefix ok
    obtain ⟨possible,size,bases,sim⟩ := ih path
    obtain ⟨fresh',c,next,_⟩ := granted g
    refine ⟨.next possible c,by simp [next,size],?_,?_⟩
    · simp [bases,fresh'.2.1,size,List.range_succ]
    · have eq : run b.volume ((xs ++ [f]).map Frame.inlet) =
          serve (run b.volume (xs.map Frame.inlet)) f.inlet := by simp [run]
      rw [eq,(single (isolation _ _).1 _).2,mapped,inlet_bound,← sim]
      simp [Gateway.attempt,c]

theorem recovered_budget {b r a m tape observed s}
    (ok : recover b r a m tape observed = some s) :
    count s.gate.items ≤ 100 ∧
    (∀ k, Project.Intent.protectedPath (some (.str k)) → s.gate.items.files k = b.volume k) ∧
    ∀ br, s.gate.items.pushes.countP (forces br) ≤ (tape.map Frame.inlet).countP (credited br) := by
  have h := replay_exact (restored ok).2.2.2.1
  refine ⟨budget h.1,constant h.1,?_⟩
  rw [h.2.2.2]
  exact console_bound _ _

theorem unique_effects {b r h s} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) :
    (s.trace.map Frame.base).Nodup ∧ s.trace.length = s.current.serial := by
  have c := consistent ok path
  rw [(replay_exact c.history).2.2.1]
  exact ⟨List.nodup_range,c.serial⟩

theorem stale_after_recovery {b r a m tape observed s}
    (ok : recover b r a m tape observed = some s) (f : Frame)
    (used : f.base ∈ tape.map Frame.base) : grant b s f = none := by
  obtain ⟨_,size,bases,_⟩ := replay_exact (restored ok).2.2.2.1
  rw [bases,List.mem_range] at used
  have bad : ¬fresh b s f := fun good => (Nat.ne_of_lt used) (good.2.1.trans size)
  simp [grant,bad]

theorem controller_reachable {b xs s} (ok : replay b xs = some s) :
    ∃ h, Physical.Runs (system b) h ⟨s,.ready⟩ := by
  induction xs using reverseInduction generalizing s with
  | nil =>
    have same : origin b = s := Option.some.inj ok
    rw [← same]
    exact ⟨[],.boot rfl⟩
  | append_singleton xs f ih =>
    obtain ⟨prior,path,g⟩ := replay_prefix ok
    obtain ⟨h,run⟩ := ih path
    have prepare : (system b).step ⟨prior,.ready⟩ (.prepare f (snapshot b prior))
        ⟨s,.pending f⟩ := by simp [system,tick,g]
    have confirm : (system b).step ⟨s,.pending f⟩ (.confirm f (snapshot b s)) ⟨s,.ready⟩ := by
      simp [system,tick]
    exact ⟨_,.next (.next run prepare) confirm⟩

theorem earlier_ports {b xs s} (ok : replay b xs = some s) :
    s.port ≤ s.serial ∧ ∀ x ∈ s.gate.items.disclosed, x.client ≤ s.serial := by
  induction xs using reverseInduction generalizing s with
  | nil =>
    have same : origin b = s := Option.some.inj ok
    rw [← same]
    exact ⟨Nat.le_refl _,by simp [origin,start,empty]⟩
  | append_singleton xs f ih =>
    obtain ⟨prior,path,g⟩ := replay_prefix ok
    obtain ⟨size,old⟩ := ih path
    obtain ⟨valid,c,new,port,_⟩ := granted g
    have le : f.port ≤ prior.serial := by
      rcases valid.2.2.1 with h|h <;> omega
    refine ⟨by omega,?_⟩
    rw [(committed c).2.2,new]
    have prev := fun x h => Nat.le_succ_of_le (old x h)
    rcases f with ⟨e,i,p,o⟩
    cases o with
    | approval => exact prev
    | guest a =>
      cases a with
      | read k =>
        intro x member
        rcases List.mem_cons.mp member with rfl|earlier
        · exact Nat.succ_le_succ le
        · exact prev _ earlier
      | _ => exact prev

theorem reconnect_needs_read {b xs s f k v x} (ok : replay b xs = some s)
    (connection : f.port = s.serial) (write : f.source = .guest (.edit k v x)) :
    grant b s f = none := by
  cases enter : grant b s f with
  | none => rfl
  | some t =>
    have ready := (committed (granted enter).2.1).1
    simp only [Frame.input,write,Action.input,inputOK,decide_eq_true_eq] at ready
    have exposure := (seen_before (replay_exact ok).1 _ _ _ ready.1).2
    have impossible := (earlier_ports ok).2 _ exposure
    rw [connection] at impossible
    exact (Nat.not_succ_le_self _ impossible).elim

/-- An installation which has lost every newer witness can present the
exact old startup inputs. No deterministic verifier of only these inputs
can both accept them when current and reject them when replayed. -/
theorem freshness_needs_witness {α : Type} (verify : α → Bool) (x y : α)
    (indistinguishable : x = y) (accepted : verify x = true) :
    verify y ≠ false := by rw [← indistinguishable,accepted]; decide

end AgentGuard.L1.Runtime.Host
