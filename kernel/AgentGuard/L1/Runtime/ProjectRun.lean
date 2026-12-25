import AgentGuard.L1.Runtime.Workspace

/-!
Project checks use the entire versioned snapshot. The challenge is created by
the resource owner, never by the client. A successful response must contain
the exact challenge, the completed case indices in order and a clean exit.
-/
namespace AgentGuard.L1.Runtime.ProjectRun
open Mediation Mediation.Gateway Host Workspace

structure Challenge where
  session : String
  policy : String
  build : String
  suite : String
  toolchain : String
  dependencies : String
  runId : String
  total : Nat
  objects : List Object
  deriving DecidableEq, Repr

structure Receipt where
  ticket : Challenge
  indices : List Nat
  status : Nat
  deriving DecidableEq, Repr

def valid (epoch : String) (files : List Object) (want : Challenge) (r : Receipt) : Bool :=
  if 0 < want.total ∧ want.total ≤ 64 then
    decide (want.session = epoch ∧ want.objects = files ∧
      want.policy ≠ "" ∧ want.build ≠ "" ∧ want.suite ≠ "" ∧ want.toolchain ≠ "" ∧
      want.dependencies ≠ "" ∧ want.runId ≠ "" ∧
      r.ticket = want ∧ r.status = 0 ∧ r.indices = List.range want.total)
  else false

theorem bound {epoch files want r} (accepted : valid epoch files want r = true) :
    0 < want.total ∧ want.total ≤ 64 ∧ want.session = epoch ∧ want.objects = files ∧
    want.policy ≠ "" ∧ want.build ≠ "" ∧ want.suite ≠ "" ∧ want.toolchain ≠ "" ∧
    want.dependencies ≠ "" ∧ want.runId ≠ "" ∧
    r.ticket = want ∧ r.status = 0 ∧ r.indices = List.range want.total := by
  unfold valid at accepted
  split at accepted
  · rename_i h
    exact ⟨h.1,h.2,of_decide_eq_true accepted⟩
  · contradiction

theorem complete {epoch files want r} (accepted : valid epoch files want r = true) :
    r.ticket = want ∧ r.ticket.objects = files ∧ r.status = 0 ∧
    r.indices.Nodup ∧ r.indices.length = want.total ∧ r.indices ≠ [] ∧
    ∀ i, i ∈ r.indices ↔ i < want.total := by
  obtain ⟨pos,_,_,snapshot,_,_,_,_,_,_,eq,status,all⟩ := bound accepted
  refine ⟨eq,eq ▸ snapshot,status,?_,?_,?_,?_⟩ <;> rw [all]
  · exact List.nodup_range
  · exact List.length_range
  · intro h
    have mem : 0 ∈ List.range want.total := List.mem_range.mpr pos
    simp [h] at mem
  · exact fun _ => List.mem_range

theorem no_rebind {epoch files want r} (accepted : valid epoch files want r = true)
    {epoch' files' want'} (later : valid epoch' files' want' r = true) :
    epoch' = epoch ∧ files' = files ∧ want' = want := by
  obtain ⟨_,_,a,b,_,_,_,_,_,_,c,_⟩ := bound accepted
  obtain ⟨_,_,u,v,_,_,_,_,_,_,w,_⟩ := bound later
  rw [← c] at a b
  rw [← w] at u v
  exact ⟨u.symm.trans a,v.symm.trans b,w.symm.trans c⟩

theorem reject_zero (epoch files want r) (empty : want.total = 0) :
    valid epoch files want r = false := by simp [valid,empty]

theorem stale_after_edit {b s p fs t xs k} (path : replay b xs = some s)
    (ok : validate b s p fs = some t) (inside : k ∈ b.keys)
    (diff : t.gate.items.files k ≠ s.gate.items.files k)
    {want r} (old : valid b.epoch (snapshot b s) want r = true) (next : Challenge) :
    valid b.epoch (snapshot b t) next r = false := by
  cases h : valid b.epoch (snapshot b t) next r with
  | false => rfl
  | true =>
    have equal := (no_rebind old h).2.1
    have member : objectAt t.gate.items.files k ∈ snapshot b t :=
      List.mem_map.mpr ⟨k,inside,rfl⟩
    rw [equal] at member
    obtain ⟨j,_,same⟩ := List.mem_map.mp member
    have key : j = k := congrArg Object.key same
    have ver := congrArg Object.version same
    simp only [objectAt,key] at ver
    have inc := (single_visibility path ok diff).1
    omega

def testStep (prior : Bool) (f : Frame) : Bool :=
  match f.source with
  | .guest .test => true
  | .guest (.edit ..) => false
  | _ => prior

def current (xs : List Frame) : Bool := xs.foldl testStep false

theorem editing_clears (xs : List Frame) (f : Frame) (k v data)
    (edit : f.source = .guest (.edit k v data)) : current (xs ++ [f]) = false := by
  simp [current,testStep,edit]

theorem requires_test (xs : List Frame) (pass : current xs = true) :
    ∃ ys f zs, xs = ys ++ f :: zs ∧ f.source = .guest .test ∧
      ∀ g ∈ zs, target g = none := by
  induction xs using Host.reverseInduction with
  | nil => contradiction
  | append_singleton xs f ih =>
    rw [current,List.foldl_append,List.foldl_cons,List.foldl_nil] at pass
    by_cases test : f.source = .guest .test
    · exact ⟨xs,f,[],rfl,test,by simp⟩
    have keep : current xs = true ∧ target f = none := by
      cases eq : f.source with
      | approval => simpa [current,target,testStep,eq] using pass
      | guest a =>
        cases a <;> simp [current,target,testStep,eq] at pass test ⊢ <;> assumption
    obtain ⟨ys,g,zs,rfl,good,later⟩ := ih keep.1
    refine ⟨ys,g,zs ++ [f],by simp,good,fun j m => ?_⟩
    rcases List.mem_append.mp m with old | new
    · exact later j old
    · obtain rfl := List.mem_singleton.mp new
      exact keep.2

/-- Only the pass bit and the fixed public case count are released.
Neither case output, arbitrary diagnostics nor a caller-selected count
are part of the projected channel. This excludes timing and resource use. -/
def view (epoch : String) (files : List Object) (expected : Challenge)
    (r : Receipt) (_privateLog : String) : Option Nat :=
  if valid epoch files expected r then some expected.total else none

theorem limited_output {e files want r s} (sameVerdict : valid e files want r = valid e files want s)
    (firstLog secondLog : String) :
    view e files want r firstLog = view e files want s secondLog := by
  simp [view,sameVerdict]

end AgentGuard.L1.Runtime.ProjectRun
