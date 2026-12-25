import AgentGuard.L1.Runtime.Proof

/-! Independent finite implementation of the file backend. The Rust host
computes this vector from the current files and applies one replacement.
It must compare every field with the Lean output and then read back the
whole vector. A successful compare checks the concrete execution. -/
namespace AgentGuard.L1.Runtime
open Mediation Mediation.Gateway Mediation.Gateway.Isolated

def replaceObject (k x : String) (o : Object) : Object :=
  if o.key = k then ⟨k,o.version+1,x⟩ else o

def backend (pre : List Object) : Source → List Object
  | .guest (.edit k _ x) => pre.map (replaceObject k x)
  | _ => pre

theorem update_agrees (v : Volume) (k x z : String) :
    objectAt (updateVolume v k x) z = replaceObject k x (objectAt v z) := by
  by_cases eq : z = k
  · subst z; simp [objectAt,updateVolume,put,replaceObject]
  · simp [objectAt,updateVolume,put,replaceObject,eq]

theorem finite_refines {b s f t} (ok : grant b s f = some t) :
    snapshot b t = backend (snapshot b s) f.source := by
  have eq := (committed (granted ok).2.1).2.2
  unfold snapshot
  rw [eq]
  rcases f with ⟨e,i,p,src⟩
  cases src with
  | approval => rfl
  | guest a =>
    cases a with
    | edit k v x =>
      change b.keys.map (objectAt (updateVolume s.gate.items.files k x)) =
        (b.keys.map (objectAt s.gate.items.files)).map (replaceObject k x)
      rw [List.map_map]
      exact List.map_congr_left (fun z _ => update_agrees _ _ _ z)
    | _ => rfl

theorem stable_plan {b s} (r : Possible b s) :
    s.items.files.checks = b.checks ∧ s.items.files.artifact = b.artifact := by
  induction r with
  | start => exact ⟨rfl,rfl⟩
  | @next s t a ts path ok ih =>
    rw [(committed ok).2.2]
    cases a with
    | client p c => cases c <;> exact ih
    | _ => exact ih

theorem real_checks {b h s now} (path : Physical.Runs (system b) h s)
    (done : s.live.gate.monitor.phase = .stopped now)
    (modified : s.live.gate.items.files ≠ b.volume) :
    b.checks ≠ [] ∧ ∀ c ∈ b.checks, (s.live.gate.items.files c.key).data = c.expected := by
  have good := (deployed path).2.1 now done modified
  unfold passed at good
  rw [(stable_plan (reachable path)).1] at good
  exact good

theorem scoped_force {b s f t br} (ok : grant b s f = some t)
    (push : f.source = .guest (.push br true)) :
    br ∈ b.branches ∧ s.consent = some (br,artifact s) ∧ t.consent = none := by
  have scope := (granted ok).1.2.2.2
  have after := (granted ok).2.2.2.2
  simp [push,inScope] at scope
  exact ⟨scope.1,scope.2,by rw [after,push]; rfl⟩

theorem guest_cannot_sign {b s f t a} (ok : grant b s f = some t)
    (guest : f.source = .guest a) (noneYet : s.consent = none) : t.consent = none := by
  rw [(granted ok).2.2.2.2,guest]
  cases a <;> simp [consentAfter,noneYet]

structure Dispatch (b : Setup) (s t : Runner) (r : Request) (f : Frame) : Prop where
  before : r = .prepare f (snapshot b s.live)
  locked : s.lock = .ready ∧ t.lock = .pending f
  binding : fresh b s.live f
  permitted : Project.Intent.Permitted (history s.live.gate.monitor) (describe (f.base+1) f.input)
  resources : t.live.gate.items = applyIO s.live.gate.items f.input
  materialized : snapshot b t.live = backend (snapshot b s.live) f.source
  counted : count t.live.gate.items ≤ 100
  advanced : t.live.serial = f.base + 1

theorem authorized {b h s r t} (path : Physical.Runs (system b) h s)
    (ok : tick b s r = (t,.issued)) : ∃ f, Dispatch b s t r f := by
  obtain ⟨f,ready,before,go,pending⟩ := release ok
  obtain ⟨valid,c,new,_⟩ := granted go
  have reached := reachable path
  exact ⟨f,before,⟨ready,pending⟩,valid,permitted reached c,(committed c).2.2,
    finite_refines go,budget (.next reached c),new.trans (by rw [valid.2.1])⟩

theorem validation {b s r t f seen u}
    (issue : tick b s r = (t,.issued))
    (ack : tick b t (.confirm f seen) = (u,.confirmed)) :
    r = .prepare f (snapshot b s.live) ∧ seen = backend (snapshot b s.live) f.source ∧
    u.live = t.live ∧ u.lock = .ready := by
  obtain ⟨g,_,origin,go,waiting⟩ := release issue
  obtain ⟨k,waiting',matchAck,rfl⟩ := acknowledged ack
  obtain rfl := Lock.pending.inj (waiting.symm.trans waiting')
  obtain ⟨rfl,rfl⟩ := Request.confirm.inj matchAck
  exact ⟨origin,finite_refines go,rfl,rfl⟩

theorem serial_monotone (b s r) : s.live.serial ≤ (tick b s r).1.live.serial := by
  cases eq : tick b s r with
  | mk t tag =>
    change s.live.serial ≤ t.live.serial
    by_cases h : tag = .issued
    · subst tag
      obtain ⟨_,_,_,go,_⟩ := release eq
      rw [(granted go).2.2.1]
      exact Nat.le_succ _
    · rw [silent eq h]; exact Nat.le_refl _

def execute (b : Setup) (s : Runner) (rs : List Request) : Runner :=
  rs.foldl (fun u r => (tick b u r).1) s

theorem serial_prefix (b s rs) : s.live.serial ≤ (execute b s rs).live.serial := by
  induction rs generalizing s with
  | nil => exact Nat.le_refl _
  | cons r rs ih => exact Nat.le_trans (serial_monotone b s r) (ih _)

theorem never_twice {b s f before t} (issue : tick b s (.prepare f before) = (t,.issued))
    (tail : List Request) (again : Frame) (same : again.base = f.base) (seen) :
    (tick b (execute b t tail) (.prepare again seen)).2 ≠ .issued := by
  obtain ⟨first,_,firstEq,step,_⟩ := release issue
  obtain ⟨rfl,_⟩ := Request.prepare.inj firstEq
  have bound := serial_prefix b t tail
  have rise := (granted step).2.2.1
  have base := (granted step).1.2.1
  cases eq : tick b (execute b t tail) (.prepare again seen) with
  | mk u tag =>
    intro h
    change tag = _ at h
    subst tag
    obtain ⟨next,_,nextEq,step',_⟩ := release eq
    obtain ⟨rfl,_⟩ := Request.prepare.inj nextEq
    have replay := (granted step').1.2.1
    omega

theorem arbitrary_prefix (b : Setup) (rs : List Request) :
    ∃ h, Physical.Runs (system b) h (execute b (initial b) rs) := by
  have aux (s h) (path : Physical.Runs (system b) h s) (xs : List Request) :
      ∃ ys, Physical.Runs (system b) ys (execute b s xs) := by
    induction xs generalizing s h with
    | nil => exact ⟨h,path⟩
    | cons r rs ih =>
      have step : (system b).step s r (tick b s r).1 := rfl
      exact ih _ _ (.next path step)
  exact aux _ [] (.boot rfl) rs

end AgentGuard.L1.Runtime
