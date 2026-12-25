import AgentGuard.L1.Mediation.Effects

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

/-- Only the public monitor commands. This is intentionally a projection;
whether it covers all physical writes is the property under investigation. -/
def recorded : Action → Option Op
  | .manage c => some c.op
  | .fire q n ts now => some (.dispatch (ticket q n ts) now)
  | _ => none

def journal (h : List Frame) : Driver.Journal := h.filterMap fun f => recorded f.action

/-- Replay consistency by itself holds even for a layout that leaks raw power. -/
theorem always_replays {g b h w} (run : Mediation.Run g b h w) :
    Driver.recover Project.workspace (journal h) = some w.guardState := by
  induction run with
  | start => rfl
  | next _ go ih =>
    cases explain go with
    | manage _ ok =>
      simp only [journal,recorded] at ih
      simp only [journal,List.filterMap_cons,recorded,Driver.recover,ih,Option.bind_some,ok]
    | fire _ ok =>
      rw [(execution_state ..).1]
      simp only [journal,recorded] at ih
      simp only [journal,List.filterMap_cons,recorded,Driver.recover,ih,Option.bind_some,ok]
    | _ => exact ih

theorem attainable {g p} (b : Disk) (flow : CanHold g p) :
    ∃ h w, Mediation.Run g b h w ∧ p ∈ w.keys ∧ w.disk = b ∧ journal h = [] := by
  induction flow with
  | root r => exact ⟨_,_,.start,r,rfl,rfl⟩
  | @copy a z _ edge ih =>
    obtain ⟨h,w,run,key,disk,empty⟩ := ih
    have move : step g w (.copy a z) = some {w with keys := z::w.keys} := by
      simp [step,key,edge]
    exact ⟨_,_,.next run move,List.Mem.head _,disk,empty⟩

theorem root_protected : Project.Intent.protectedPath (some (.str "AGENTS.md")) :=
  Or.inr ⟨_,rfl,List.Mem.head _⟩

/-- No limitation on the number of transfers. An untrusted holder of a raw
key can change the protected object without a single monitor command. -/
theorem unobserved (g : Layout) (b : Disk) (bad : ¬ Confined g) :
    ∃ h w p w', Mediation.Run g b h w ∧ w.disk = b ∧ journal h = [] ∧
      step g w (.direct p "AGENTS.md" "x") = some w' ∧
      w'.guardState = w.guardState ∧ w'.disk "AGENTS.md" ≠ b "AGENTS.md" := by
  unfold Confined at bad
  obtain ⟨p,hp⟩ := Classical.not_forall.mp bad
  obtain ⟨flow,agent⟩ := Classical.not_imp.mp hp
  obtain ⟨h,w,run,key,disk,empty⟩ := attainable b flow
  refine ⟨h,w,p,{w with disk := put w.disk "AGENTS.md" "x"},run,disk,empty,?_,rfl,?_⟩
  · simp [step,agent,key]
  · change put w.disk "AGENTS.md" "x" "AGENTS.md" ≠ b "AGENTS.md"
    rw [disk]
    exact put_changes b _ _

/-- An exact characterization for this service, not just a sufficient test. -/
theorem immutable_iff (g : Layout) (b : Disk) : Immutable g b ↔ check g = true := by
  rw [check_iff]
  constructor
  · intro safety
    apply Classical.byContradiction
    intro bad
    obtain ⟨_,_,_,_,run,_,_,go,_,neq⟩ := unobserved g b bad
    exact neq (safety _ _ (.next run go) _ root_protected)
  · exact fun safe _ _ run => protected_unchanged safe run

/-- A leaking authority graph prevents *any* choice of simulation witness,
even one that uses a different view of the host state. -/
theorem refines_iff (g : Layout) (b : Disk) :
    Nonempty (Refines (host g b) Project.workspace) ↔ check g = true := by
  rw [check_iff]
  constructor
  · rintro ⟨m⟩
    apply Classical.byContradiction
    intro bad
    obtain ⟨h,w,p,w',run,_,_,go,_,_⟩ := unobserved g b bad
    let r := request ⟨p,"AGENTS.md",.write (w.disk "AGENTS.md").version "x"⟩ 0
    have eff : (host g b).step w (some r) w' := ⟨_,go,rfl⟩
    have granted := ProjectProof.nine_at_host_effect m (ran run) eff
    exact (granted.2.2.2.1 (List.Mem.head _)) root_protected
  · exact fun cut => ⟨refinement b cut⟩

set_option maxHeartbeats 6000000 in
theorem initial_stop :
    ∃ s, advance Project.workspace (initial Project.workspace) (.stop 0) = some s ∧
      s.phase = .stopped 0 := by
  let start := initial Project.workspace
  have yes : checkFast Project.workspace start.fast (stopCall 0) = true := by
    decide +kernel
  exact ⟨{start with phase := .stopped 0},by simp [advance,start,initial,State.latest,show
    checkFast Project.workspace (initFast Project.workspace) (stopCall 0) = true from yes],rfl⟩

/-- Two concrete executions under the very same configuration, initial data
and monitor. They have identical public operation streams and final monitor
states, including a successful Stop. They disagree on the protected object. -/
theorem same_stop (g : Layout) (b : Disk) (bad : ¬ Confined g) :
    ∃ h₀ h₁ w₀ w₁, Mediation.Run g b h₀ w₀ ∧ Mediation.Run g b h₁ w₁ ∧
      journal h₀ = [.stop 0] ∧ journal h₁ = journal h₀ ∧
      w₀.guardState = w₁.guardState ∧ w₀.guardState.phase = .stopped 0 ∧
      w₀.disk = b ∧ w₁.disk "AGENTS.md" ≠ b "AGENTS.md" := by
  obtain ⟨h,w,p,v,path,old,empty,raw,same,diff⟩ := unobserved g b bad
  have initialAt : initial Project.workspace = w.guardState := by
    have replay := always_replays path
    rw [empty,Driver.recover] at replay
    exact Option.some.inj replay
  obtain ⟨s,go,phase⟩ := initial_stop
  have done (a : World) (eq : a.guardState = w.guardState) :
      step g a (.manage (.stop 0)) = some {a with guardState := s} := by
    simp [step, Control.enabled,Control.op,eq,← initialAt,go]
  have ok₀ := Mediation.Run.next path (done w rfl)
  have ok₁ := Mediation.Run.next (.next path raw) (done v same)
  refine ⟨_,_,_,_,ok₀,ok₁,?_,rfl,rfl,phase,old,diff⟩
  change Op.stop 0 :: journal h = _
  rw [empty]

/-- Any predicate of the public record alone (including its deterministic
summaries) which accepts the ordinary Stop run also accepts a non-immutable
execution. Rejecting everything would be sound but vacuous. -/
theorem log_limit (g : Layout) (b : Disk) (bad : ¬ Confined g)
    (accept : Driver.Journal → Prop) (normal : accept [.stop 0]) :
    ∃ h w, Mediation.Run g b h w ∧ accept (journal h) ∧
      Driver.recover Project.workspace (journal h) = some w.guardState ∧
      w.guardState.phase = .stopped 0 ∧ w.disk "AGENTS.md" ≠ b "AGENTS.md" := by
  obtain ⟨_,h,_,w,_,run,good,same,eq,phase,_,diff⟩ := same_stop g b bad
  exact ⟨h,w,run,by rwa [same,good],always_replays run,by rwa [← eq],diff⟩

end Mediation
