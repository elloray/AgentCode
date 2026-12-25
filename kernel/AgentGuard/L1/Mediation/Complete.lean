import AgentGuard.L1.Mediation.Witness

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

/-- Conclusions about a single mutation in the object service. -/
structure Accounted (h : List Frame) (w : World) (a : Action) (w' : World)
    (o : Key) (p : Subject) (x : String) (n ts now : Nat) : Prop where
  sent : a = .fire ⟨p,o,.write (w.disk o).version x⟩ n ts now
  priorRead : ActualRead p o (w.disk o) h
  reservation : ∃ u, (⟨u,.manage (.reserve ⟨p,o,.write (w.disk o).version x⟩ ts)⟩ : Frame) ∈ h ∧
    u.guardState.serial + 1 = n
  exactTicket : w.guardState.phase = .held (ticket ⟨p,o,.write (w.disk o).version x⟩ n ts)
  freshTime : ts ≤ now
  dispatch : advance Project.workspace w.guardState
    (.dispatch (ticket ⟨p,o,.write (w.disk o).version x⟩ n ts) now) = some w'.guardState
  rules : Project.Intent.Permitted (events w.guardState.journal)
    (request ⟨p,o,.write (w.disk o).version x⟩ now).call
  sentState : w'.guardState.phase = .sent (ticket ⟨p,o,.write (w.disk o).version x⟩ n now)
  exactEffect : w'.disk = put w.disk o x
  version : (w'.disk o).version = (w.disk o).version + 1
  data : (w'.disk o).data = x
  onlyOne : ∀ k, k ≠ o → w'.disk k = w.disk k
  notProtected : ¬Project.Intent.protectedPath (some (.str o))

/-- Quantifies over all reachable prefixes and the external before/after
store, including transitions which never go through the driver. -/
def NoBypass (g : Layout) (b : Disk) : Prop :=
  ∀ h w a w' o, Mediation.Run g b h w → step g w a = some w' → w'.disk o ≠ w.disk o →
    ∃ p x n ts now, Accounted h w a w' o p x n ts now

theorem no_bypass {g : Layout} (b : Disk) (cut : Confined g) : NoBypass g b := by
  intro h w a w' o path next delta
  obtain ⟨p,v,x,n,ts,now,act,fresh,issue,disk⟩ := changed cut path next delta
  simp only [ready,decide_eq_true_eq] at fresh
  obtain ⟨seen,rfl⟩ := fresh
  have reached := reachable cut path
  obtain ⟨held,_,time,_,_,res⟩ := dispatch_evidence reached issue
  have rules := ProjectProof.nine_at_dispatch reached issue
  rw [refreshed] at rules res
  obtain ⟨u,q,t,prior,matchReq⟩ := reservation_origin path _ held
  obtain ⟨sameTask,serial,sameTime⟩ := bound matchReq
  subst q t
  refine ⟨p,x,n,ts,now,act,(witnessed cut path p o _ seen).2,⟨u,prior,serial⟩,
    held,time,issue,rules,by rw [res],disk,?_,?_,?_,?_⟩
  · simp [disk,put]
  · simp [disk,put]
  · intro k other
    simp [disk,put,other]
  · exact rules.2.2.2.1 (List.Mem.head _)

theorem no_bypass_iff (g : Layout) (b : Disk) :
    NoBypass g b ↔ check g = true := by
  rw [check_iff]
  constructor
  · intro evidence
    apply Classical.byContradiction
    intro bad
    obtain ⟨h,w,p,v,run,old,_,go,_,delta⟩ := unobserved g b bad
    rw [← old] at delta
    obtain ⟨_,_,_,_,_,account⟩ := evidence _ _ _ _ _ run go delta
    exact account.notProtected root_protected
  · exact no_bypass b

/-- A fixed graph that passes the executable check is both necessary and
sufficient, in this specific model, for each of the three conclusions. -/
theorem characterization (g : Layout) (b : Disk) :
    (check g = true ↔ NoBypass g b) ∧ (check g = true ↔ Immutable g b) ∧
    (check g = true ↔ Nonempty (Refines (host g b) Project.workspace)) :=
  ⟨(no_bypass_iff ..).symm,(immutable_iff ..).symm,(refines_iff ..).symm⟩

inductive Steps (g : Layout) : World → World → Prop where
  | here (w : World) : Steps g w w
  | more {u v w a} : Steps g u v → step g v a = some w → Steps g u w

theorem intervening {g u v} (path : Steps g u v) :
    Later Project.workspace u.guardState v.guardState := by
  induction path with
  | here => exact .here _
  | more _ go ih =>
    cases explain go with
    | manage _ ok => exact .after _ ih ok
    | fire _ ok => rw [(execution_state ..).1]; exact .after _ ih ok
    | _ => exact ih

theorem subsequent {g b h u v} (run : Mediation.Run g b h u) (path : Steps g u v) :
    ∃ h', Mediation.Run g b h' v := by
  induction path with
  | here => exact ⟨_,run⟩
  | more _ go ih =>
    obtain ⟨_,prior⟩ := ih
    exact ⟨_,.next prior go⟩

/-- Two actual writes separated by any number of operations (including lost
receipts and recovery) necessarily have distinct increasing ticket numbers. -/
theorem no_double_effect {g b h s a t u d v o k} (valid : check g = true)
    (path : Mediation.Run g b h s)
    (one : step g s a = some t) (delta : t.disk o ≠ s.disk o)
    (between : Steps g t u)
    (two : step g u d = some v) (delta' : v.disk k ≠ u.disk k) :
    ∃ q n ts now q' n' ts' now',
      a = .fire q n ts now ∧ d = .fire q' n' ts' now' ∧ n < n' := by
  obtain ⟨_,past⟩ := subsequent (.next path one) between
  have cut := (check_iff g).mp valid
  obtain ⟨_,_,_,_,_,first⟩ := no_bypass b cut _ _ _ _ _ path one delta
  obtain ⟨_,_,_,_,_,last⟩ := no_bypass b cut _ _ _ _ _ past two delta'
  exact ⟨_,_,_,_,_,_,_,_,first.sent,last.sent,
     ticket_once (reachable cut path) first.dispatch (intervening between) last.dispatch⟩

theorem waiting_freezes_store {g b h s a t} (valid : check g = true)
    (path : Mediation.Run g b h s) (next : step g s a = some t)
    (busy : (∃ q, s.guardState.phase = .sent q ∨ s.guardState.phase = .unknown q) ∨
            (∃ n, s.guardState.phase = .stopped n)) :
    t.disk = s.disk := by
  funext k
  apply Classical.byContradiction
  intro diff
  obtain ⟨_,_,_,_,_,proof⟩ := (no_bypass_iff g b).mpr valid _ _ _ _ _ path next diff
  rw [proof.exactTicket] at busy
  simp at busy

end Mediation
