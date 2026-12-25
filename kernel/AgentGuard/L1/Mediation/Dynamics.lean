import AgentGuard.L1.Mediation.Store

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

/-- Invert the executable transitions. No security property is assumed. -/
inductive Move (g : Layout) (w : World) : Action → World → Prop where
  | silent : Move g w .silent w
  | copy {p q} (key : p ∈ w.keys) (flow : (p,q) ∈ g.transfers) :
      Move g w (.copy p q) {w with keys := q::w.keys}
  | drop (p) : Move g w (.drop p) {w with keys := w.keys.filter (· != p)}
  | direct {p} (o x) (agent : p ∉ g.trusted) (key : p ∈ w.keys) :
      Move g w (.direct p o x) {w with disk := put w.disk o x}
  | manage {c : Control} {s} (enabled : c.enabled w = true)
      (ok : advance Project.workspace w.guardState c.op = some s) :
      Move g w (.manage c) {w with guardState := s}
  | fire {q n ts now s} (fresh : ready w q = true)
      (ok : advance Project.workspace w.guardState (.dispatch (ticket q n ts) now) = some s) :
      Move g w (.fire q n ts now) (execute w q s)

theorem explain {g w w' a} (ok : step g w a = some w') : Move g w a w' := by
  cases a <;> simp only [step, Option.ite_none_right_eq_some, Option.some.injEq,
    Option.map_eq_some_iff] at ok
  · subst w'; exact .silent
  · obtain ⟨⟨k,e⟩,rfl⟩ := ok; exact .copy k e
  · subst w'; exact .drop _
  · obtain ⟨⟨p,k⟩,rfl⟩ := ok; exact .direct _ _ p k
  · obtain ⟨en,_,go,rfl⟩ := ok; exact .manage en go
  · obtain ⟨en,_,go,rfl⟩ := ok; exact .fire en go

theorem execution_state (w q s) :
    (execute w q s).guardState = s ∧ (execute w q s).keys = w.keys := by
  cases q with | mk _ _ job => cases job <;> exact ⟨rfl,rfl⟩

theorem holders {g b h w} (run : Mediation.Run g b h w) :
    ∀ p ∈ w.keys, CanHold g p := by
  induction run with
  | start => exact fun _ r => .root r
  | next _ go ih =>
    cases explain go with
    | copy k e =>
      intro p key
      rcases List.mem_cons.mp key with same|old
      · subst p; exact .copy (ih _ k) e
      · exact ih p old
    | drop => exact fun p key => ih p (List.mem_filter.mp key).1
    | fire => rw [(execution_state ..).2]; exact ih
    | _ => exact ih

theorem rejects_direct {g b h w} (cut : Confined g) (run : Mediation.Run g b h w)
    (p o x) : step g w (.direct p o x) = none := by
  unfold step
  exact ite_eq_right (fun h => h.1 (cut _ (holders run p h.2)))

/-- The state invariant for the actual object service uses no choice of
which effects to count: direct writes are included in output. -/
def host (g : Layout) (b : Disk) : Host World where
  boots w := w = boot g b
  step w out w' := ∃ a, step g w a = some w' ∧ output w a = out
  observe w := events w.guardState.journal

theorem possible {g b w} (path : (host g b).Possible w) : ∃ h, Mediation.Run g b h w := by
  induction path with
  | boot eq =>
    change _ = boot g b at eq
    rw [eq]
    exact ⟨[],.start⟩
  | move _ eff ih =>
    obtain ⟨a,ok,_⟩ := eff
    obtain ⟨h,run⟩ := ih
    exact ⟨_,.next run ok⟩

theorem ran {g b h w} (path : Mediation.Run g b h w) : (host g b).Possible w := by
  induction path with
  | start => exact .boot rfl
  | @next _ w _ a _ go ih =>
    exact .move (out := output w a) ih ⟨a,go,rfl⟩

/-- A proved instance of the *project's* simulation interface. Its sole
configuration premise talks about the authority graph, not allowed calls. -/
def refinement {g : Layout} (b : Disk) (cut : Confined g) :
    Refines (host g b) Project.workspace where
  view := World.guardState
  init w starts := by change w = _ at starts; rw [starts]; rfl
  observations _ _ := rfl
  simulate w out w' path eff := by
    obtain ⟨h,run⟩ := possible path
    obtain ⟨a,go,rfl⟩ := eff
    cases explain go with
    | direct _ _ bad key => exact False.elim (bad (cut _ (holders run _ key)))
    | manage en ok =>
      apply Or.inr
      refine ⟨_,?_,ok⟩
      rename_i c _
      cases c <;> rfl
    | fire fresh ok =>
      rw [(execution_state ..).1]
      exact Or.inr ⟨_,rfl,ok⟩
    | _ => exact Or.inl ⟨rfl,rfl⟩

theorem reachable {g b h w} (cut : Confined g) (run : Mediation.Run g b h w) :
    Reach Project.workspace w.guardState :=
  simulate_prefix (refinement b cut) (ran run)

theorem observed {g b h w w' a req} (cut : Confined g) (run : Mediation.Run g b h w)
    (ok : step g w a = some w') (obs : output w a = some req) :
    Project.Intent.Permitted (events w.guardState.journal) req.call :=
  ProjectProof.nine_at_host_effect (refinement b cut) (ran run) ⟨a,ok,obs⟩

end Mediation
