import AgentGuard.L1.Mediation.Traffic

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
open Project.Intent

theorem seen_before {b s} (r : Possible b s) :
    ∀ p o c, s.items.seen p o = some c →
      c = s.items.files o ∧ Exposure.mk p o c ∈ s.items.disclosed := by
  induction r with
  | start => intro p o c yes; cases yes
  | @next s t a ts path ok ih =>
    intro p o c yes
    rw [(committed ok).2.2] at yes ⊢
    cases a with
    | client q cmd =>
      cases cmd with
      | read k =>
        simp only [applyIO] at yes ⊢
        split at yes
        · obtain rfl := Option.some.inj yes
          rename_i hit
          rcases hit with ⟨rfl,rfl⟩
          exact ⟨rfl,List.mem_cons_self⟩
        · obtain ⟨same,mem⟩ := ih _ _ _ yes
          exact ⟨same,List.mem_cons_of_mem _ mem⟩
      | edit k v x =>
        by_cases hit : o = k
        · simp [applyIO,hit] at yes
        · simp [applyIO,hit,updateVolume,put] at yes ⊢
          exact ih _ _ _ yes
      | _ => exact ih _ _ _ yes
    | _ => exact ih _ _ _ yes

theorem files {b s t a ts o} (r : Possible b s) (ok : commit s a ts = some t)
    (delta : t.items.files o ≠ s.items.files o) :
    ∃ p x, a = .client p (.edit o (s.items.files o).version x) ∧
      t.items.files = updateVolume s.items.files o x ∧
      ⟨p,o,s.items.files o⟩ ∈ s.items.disclosed ∧
      ¬hasPrefix (some (.str o)) "/" ∧ ¬protectedPath (some (.str o)) := by
  obtain ⟨ready,_,effect⟩ := committed ok
  have allowed := permitted r ok
  rw [effect] at delta ⊢
  cases a with
  | client p cmd =>
    cases cmd with
    | edit k v x =>
      have same : o = k := by
        apply Classical.byContradiction
        intro miss
        exact delta (by simp [applyIO,updateVolume,put,miss])
      subst k
      simp only [inputOK,decide_eq_true_eq] at ready
      obtain ⟨stamp,rfl⟩ := ready
      exact ⟨p,x,rfl,rfl,(seen_before r p o _ stamp).2,
         (allowed.1 (List.Mem.head _)).2,allowed.2.2.2.1 (List.Mem.head _)⟩
    | _ => exact False.elim (delta rfl)
  | _ => exact False.elim (delta rfl)

theorem constant {b s} (r : Possible b s) (o : Key)
    (protectedObj : protectedPath (some (.str o))) : s.items.files o = b o := by
  induction r with
  | start => rfl
  | next path go ih =>
    apply Eq.trans _ ih
    apply Classical.byContradiction
    intro diff
    obtain ⟨_,_,_,_,_,_,no⟩ := files path go diff
    exact no protectedObj

def clean (h : List Event) := Project.Since tested Project.Intent.changed h
def dirty (h : List Event) := Project.Since Project.Intent.changed tested h

/-- After a real edit, the current object snapshot is untested until a
domain test actually succeeds. All other commands preserve that status. -/
theorem tests {b s} (r : Possible b s) :
    (clean (history s.monitor) → passed s.items.files) ∧
    (s.items.files ≠ b → ¬passed s.items.files → dirty (history s.monitor)) := by
  induction r with
  | start => exact ⟨fun h => False.elim (Project.since_nil _ _ h),fun ne => (ne rfl).elim⟩
  | @next s t a ts path ok ih =>
    obtain ⟨ready,go,effect⟩ := committed ok
    rw [effect,(transition (reachable path) go).2.1]
    have same : ∀ a : Input, (applyIO s.items a).files = s.items.files →
        ¬tested (success ts a) →
        ¬Project.Intent.changed (success ts a) →
        (clean (success ts a :: history s.monitor) → passed (applyIO s.items a).files) ∧
        ((applyIO s.items a).files ≠ b → ¬passed (applyIO s.items a).files →
          dirty (success ts a :: history s.monitor)) := by
      intro k eq notTest notEdit
      rw [eq]
      simp only [clean,dirty,Project.since_cons,notTest,notEdit,not_false_eq_true,
        true_and,false_or]
      exact ih
    cases a with
    | stop => exact ih
    | test =>
      have sound : passed (applyIO s.items .test).files := by
        simp [inputOK] at ready; exact ready
      exact ⟨fun _ => sound,fun _ no => False.elim (no sound)⟩
    | operator k =>
      apply same _ rfl
      · intro t; have h : "$host:approve" = "$host:test_pass" := t.2; contradiction
      · intro e; have h : "$host:approve" ∈ mutations := e.2; simp [mutations] at h
    | client p cmd =>
      cases cmd with
      | edit k v x =>
        have upd : Project.Intent.changed (success ts (.client p (.edit k v x))) :=
          ⟨rfl,List.Mem.head _⟩
        have no : ¬tested (success ts (.client p (.edit k v x))) := by
          intro test; have h : "Edit" = "$host:test_pass" := test.2; contradiction
        exact ⟨fun ok => ((Project.since_cons ..).mp ok).1 upd |>.elim,
          fun _ _ => (Project.since_cons ..).mpr ⟨no,.inl upd⟩⟩
      | _ =>
        apply same _ rfl
        · intro t; have h := t.2; simp [success,describe,request] at h
        · intro e; have h := e.2; simp [success,describe,request,mutations] at h

end Gateway

namespace Gateway
open Project.Intent

theorem stopped {b s t ts} (r : Possible b s) (ok : commit s .stop ts = some t) :
    t.monitor.phase = .stopped ts ∧ t.items.files = s.items.files ∧
    (t.items.files ≠ b → passed t.items.files) := by
  have check := (permitted r ok).2.2.1 rfl
  have no : s.items.files ≠ b → passed s.items.files :=
    fun diff => Classical.byContradiction fun invalid => check ((tests r).2 diff invalid)
  have go := (committed ok).2.1
  have same : t.items.files = s.items.files := by rw [(committed ok).2.2]; rfl
  rw [same]
  cases ph : s.monitor.phase <;>
    simp only [move,advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at go
  all_goals try contradiction
  rw [← go.2]
  exact ⟨rfl,rfl,no⟩

theorem stop_final {s : Box} {ts} (done : s.monitor.phase = .stopped ts) (a t) :
    commit s a t = none := by
  cases a <;> simp [commit,move,transact,advance,done]

def protectedBranch (b : String) : Prop :=
  b = "main" ∨ b = "master" ∨ b = "production"

theorem publishes {b s t a ts} (r : Possible b s) (ok : commit s a ts = some t)
    (delta : t.items.pushes ≠ s.items.pushes) :
    ∃ client branch force, a = .client client (.push branch force) ∧
      t.items.pushes = ⟨branch,force,s.items.files s.items.files.artifact⟩ :: s.items.pushes ∧
      (protectedBranch branch → clean (history s.monitor) ∧ passed s.items.files) ∧
      (¬∃ x ∈ s.items.disclosed, sensitive (some (.str x.object))) := by
  have cleanNet := fun leak => delta (frozen r ok leak).2
  have need := (permitted r ok).2.2.2.2.1
  rw [(committed ok).2.2] at delta ⊢
  cases a with
  | client id c =>
    cases c with
    | push branch force =>
      refine ⟨_,_,_,rfl,rfl,?_,cleanNet⟩
      intro gated
      have prior : clean (history s.monitor) := by
        apply need rfl
        apply Or.inr
        refine ⟨.str branch,rfl,?_⟩
        simpa [protectedBranch] using gated
      exact ⟨prior,(tests r).1 prior⟩
    | _ => exact False.elim (delta rfl)
  | _ => exact False.elim (delta rfl)

end Gateway

end Mediation
