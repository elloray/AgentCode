import AgentGuard.L1.Mediation.Limits

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

/-- Some prior real read returned this cell to this client. Each state
between that read and the current operation had this very same cell. -/
inductive ActualRead (p : Subject) (o : Key) (c : Cell) : List Frame → Prop where
  | here {h w} (n ts now) (seen : w.disk o = c) :
      ActualRead p o c (⟨w,.fire ⟨p,o,.read⟩ n ts now⟩::h)
  | earlier {h w a} (prior : ActualRead p o c h) (same : w.disk o = c) :
      ActualRead p o c (⟨w,a⟩::h)

/-- A read stamp is derived, never trusted as evidence from the client. -/
theorem witnessed {g b h w} (cut : Confined g) (run : Mediation.Run g b h w) :
    ∀ p o c, w.seen p o = some c → w.disk o = c ∧ ActualRead p o c h := by
  induction run with
  | start => intro p o c seen; cases seen
  | @next h w w' a path go ih =>
    intro p o c seen
    cases explain go with
    | direct _ _ bad key => exact False.elim (bad (cut _ (holders path _ key)))
    | @fire q n ts now s fresh ok =>
      rcases q with ⟨client,k,knd⟩
      cases knd with
      | read =>
        simp only [execute] at seen
        split at seen
        · rename_i hit
          rcases hit with ⟨rfl,rfl⟩
          obtain rfl := Option.some.inj seen
          exact ⟨rfl,.here _ _ _ rfl⟩
        · obtain ⟨e,old⟩ := ih p o c seen
          exact ⟨e,.earlier old e⟩
      | write v x =>
        by_cases hit : o = k
        · simp [execute,hit] at seen
        · simp [execute,hit] at seen
          obtain ⟨e,old⟩ := ih p o c seen
          exact ⟨by simp [execute,put,hit,e],.earlier old e⟩
    | _ =>
      obtain ⟨e,old⟩ := ih p o c seen
      exact ⟨e,.earlier old e⟩

/-- An outstanding reservation has an actual source in the past execution. -/
def Reserved (h : List Frame) (t : Ticket) : Prop :=
  ∃ w q ts, (⟨w,Action.manage (.reserve q ts)⟩ : Frame) ∈ h ∧
    ticket q (w.guardState.serial + 1) ts = t

theorem reserved_cons {h t} (old : Reserved h t) (f : Frame) : Reserved (f::h) t := by
  obtain ⟨w,q,ts,mem,eq⟩ := old
  exact ⟨w,q,ts,List.mem_cons_of_mem _ mem,eq⟩

theorem reservation_origin {g b h w} (run : Mediation.Run g b h w) :
    ∀ t, w.guardState.phase = .held t → Reserved h t := by
  induction run with
  | start => intro t held; contradiction
  | @next h w w' a path go ih =>
    intro t held
    cases explain go with
    | @manage c s en ok =>
      change s.phase = .held t at held
      cases c <;> cases ph : w.guardState.phase <;>
        simp only [Control.op,advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at ok
      all_goals try contradiction
      all_goals first | subst s | obtain ⟨_,rfl⟩ := ok
      all_goals simp only [append,Phase.held.injEq,reduceCtorEq] at held
      · exact ⟨w,_,_,List.Mem.head _,held⟩
      · subst t; exact reserved_cons (ih _ ph) _
    | fire _ ok =>
      rw [(execution_state ..).1] at held
      cases ph : w.guardState.phase <;>
        simp only [advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at ok
      all_goals try contradiction
      all_goals obtain ⟨_,rfl⟩ := ok; cases held
    | _ => exact reserved_cons (ih _ held) _

end Mediation
