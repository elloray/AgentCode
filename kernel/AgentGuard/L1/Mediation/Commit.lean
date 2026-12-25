import AgentGuard.L1.Mediation.Examples

/-!
A *proposed* resource endpoint with one linearization point. Competing
proposals may have been prepared arbitrarily far in the past. Only the object
service has the durable root. Every commit checks the current root and uses
service time, not the timestamp in a client proposal. No client supplies a
replacement world. Atomic durable compare-and-update, a non-rollback root
and the interpretation of service time are explicit platform assumptions.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

namespace Resource

structure Root where
  revision : Nat
  last : Nat
  world : World

structure Proposal where
  base : Nat
  command : Action
  deriving Repr

def start (g : Layout) (b : Disk) : Root := ⟨0,0,boot g b⟩

def stamp (now : Nat) : Action → Action
  | .fire q n ts _ => .fire q n ts now
  | .manage (.reserve q _) => .manage (.reserve q now)
  | .manage (.receipt t _) => .manage (.receipt t now)
  | .manage (.reconcile t _) => .manage (.reconcile t now)
  | .manage (.test _) => .manage (.test now)
  | .manage (.stop _) => .manage (.stop now)
  | other => other

def onTime (ttl : Nat) : Action → Bool
  | .fire _ _ ts now => decide (ts ≤ now ∧ now ≤ ts + ttl)
  | _ => true

/-- This extra age limit belongs to this experiment, not to the existing
workspace policy. It illustrates the check at the object mutation boundary. -/
def publish (g : Layout) (ttl : Nat) (r : Root) (p : Proposal) (now : Nat) : Option Root :=
  let a := stamp now p.command
  if p.base = r.revision ∧ r.last ≤ now ∧ onTime ttl a then
    (step g r.world a).map fun w => ⟨r.revision + 1,now,w⟩
  else none

inductive Event where
  | submit (p : Proposal) (now : Nat)
  | crash
  | loseReply
  deriving Repr

def advanceRoot (g : Layout) (ttl : Nat) (r : Root) : Event → Root
  | .submit p now => (publish g ttl r p now).getD r
  | .crash | .loseReply => r

def drive (g : Layout) (ttl : Nat) (r : Root) (xs : List Event) : Root :=
  xs.foldl (advanceRoot g ttl) r

theorem accepted {g ttl r p now r'} (yes : publish g ttl r p now = some r') :
    p.base = r.revision ∧ r.last ≤ now ∧ onTime ttl (stamp now p.command) = true ∧
    r'.revision = r.revision + 1 ∧ r'.last = now ∧
    step g r.world (stamp now p.command) = some r'.world := by
  simp only [publish,Option.ite_none_right_eq_some,Option.map_eq_some_iff] at yes
  obtain ⟨⟨same,clock,fresh⟩,w,ok,rfl⟩ := yes
  exact ⟨same,clock,fresh,rfl,rfl,ok⟩

theorem progress (g ttl r e) :
    let v := advanceRoot g ttl r e
    r.revision ≤ v.revision ∧ r.last ≤ v.last ∧ Steps g r.world v.world := by
  cases e with
  | submit p now =>
    simp only [advanceRoot]
    cases ans : publish g ttl r p now with
    | none => exact ⟨Nat.le_refl _,Nat.le_refl _,.here _⟩
    | some v =>
      obtain ⟨_,clock,_,rev,last,move⟩ := accepted ans
      exact ⟨rev.symm ▸ Nat.le_succ _,last.symm ▸ clock,.more (.here _) move⟩
  | _ => exact ⟨Nat.le_refl _,Nat.le_refl _,.here _⟩

theorem over_time (g ttl r xs) :
    let v := drive g ttl r xs
    r.revision ≤ v.revision ∧ r.last ≤ v.last ∧ Steps g r.world v.world := by
  induction xs generalizing r with
  | nil => exact ⟨Nat.le_refl _,Nat.le_refl _,.here _⟩
  | cons e ys ih =>
    have p := progress g ttl r e
    specialize ih (advanceRoot g ttl r e)
    have chain {a b c} (ab : Steps g a b) (bc : Steps g b c) : Steps g a c := by
      induction bc with
      | here => exact ab
      | more _ step ih' => exact .more ih' step
    exact ⟨Nat.le_trans p.1 ih.1,Nat.le_trans p.2.1 ih.2.1,chain p.2.2 ih.2.2⟩

/-- At most one proposal prepared on a given revision can succeed, even
with delayed retries and crashes interleaved after the first commit. -/
theorem first_wins {g ttl r p now v} (yes : publish g ttl r p now = some v)
    (xs : List Event) (other : Proposal) (same : other.base = p.base) (later : Nat) :
    publish g ttl (drive g ttl v xs) other later = none := by
  obtain ⟨old,_,_,rev,_⟩ := accepted yes
  have bound := (over_time g ttl v xs).1
  have diff : other.base ≠ (drive g ttl v xs).revision := by omega
  simp [publish,diff]

theorem too_late {g ttl r e q n ts hint now} (late : ts + ttl < now) :
    publish g ttl r ⟨e,.fire q n ts hint⟩ now = none := by
  simp [publish,stamp,onTime,Nat.not_le.mpr late]

theorem epoch {g ttl b xs} :
    ∃ h, Mediation.Run g b h (drive g ttl (start g b) xs).world :=
  subsequent Mediation.Run.start (over_time g ttl (start g b) xs).2.2

end Resource

namespace Resource

/-- Resource-side theorem over any interleaving. The conclusion mentions
the server clock at commit, not the hint supplied by the proposer. -/
theorem committed {g ttl b xs p now o} (checked : check g = true) :
    let r := drive g ttl (start g b) xs
    let v := advanceRoot g ttl r (.submit p now)
    v.world.disk o ≠ r.world.disk o →
      ∃ h id text n ts, Mediation.Run g b h r.world ∧
        Accounted h r.world (stamp now p.command) v.world o id text n ts now ∧
        ts ≤ now ∧ now ≤ ts + ttl ∧ p.base = r.revision ∧ v.revision = r.revision + 1 := by
  intro r v delta
  obtain ⟨h,run⟩ := epoch (g := g) (b := b) (xs := xs) (ttl := ttl)
  have did : publish g ttl r p now = some v := by
    simp only [v,advanceRoot] at delta ⊢
    cases result : publish g ttl r p now with
    | none => rw [result] at delta; exact False.elim (delta rfl)
    | some => rfl
  obtain ⟨base,_,timely,rev,_,go⟩ := accepted did
  obtain ⟨id,text,n,ts,clock,proof⟩ := (no_bypass_iff g b).mpr checked _ _ _ _ _ run go delta
  have act := proof.sent
  rw [act] at timely
  have t : clock = now := by
    cases c : p.command <;> simp [stamp,c] at act
    all_goals try exact act.2.2.2.symm
    rename_i op
    cases op <;> simp at act
  subst clock
  exact ⟨h,id,text,n,ts,run,proof,proof.freshTime,(of_decide_eq_true timely).2,base,rev⟩

/-- Reusing an old complete root would repeat the same decision. Local
state alone cannot substitute for a root protected from rollback. -/
theorem rollback_boundary {g ttl r p now v} (yes : publish g ttl r p now = some v) :
    publish g ttl v p now = none ∧ (advanceRoot g ttl r (.submit p now)) = v := by
  exact ⟨first_wins yes [] p rfl now,by simp [advanceRoot,yes]⟩

end Resource

end Mediation
