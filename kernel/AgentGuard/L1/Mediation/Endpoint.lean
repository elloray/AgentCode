import AgentGuard.L1.Mediation.Commit

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

/-- Compose with the production sealed-log checker. The matching premise
compares sequences of *monitor commands*. It does not assert that every disk
effect went through the monitor. That follows separately from the graph.
The signature, authentic input, and real-to-model mapping are not supplied
by this theorem. -/
theorem from_seal {g b h w line j d}
    (cut : check g = true) (path : Mediation.Run g b h w)
    (selector : Wire.selected line = .ok "protocolL1Sealed")
    (ok : (Wire.reply line).getObjVal? "ok" = .ok (.bool true))
    (input : AgentGuard.Json.parse line = .ok j) (requested : Codec.reference j = .ok .workspace)
    (parsed : Audit.read j = .ok d) (same : d.journal = journal h) :
    NoBypass g b ∧ (∀ o, Project.Intent.protectedPath (some (.str o)) → w.disk o = b o) ∧
    (w.disk ≠ b → validData w.disk) ∧
    ∃ now, w.guardState.phase = .stopped now ∧
      Project.Intent.Conforms (events w.guardState.journal) ∧
      (events w.guardState.journal).countP Project.Intent.charged ≤ 100 ∧
      Project.Intent.Permitted (events w.guardState.journal) (stopCall now) := by
  obtain ⟨obj,now,items,cert,_,history,budget,clean⟩ :=
    Closed.workspace_seal selector ok input requested
  have eq := Except.ok.inj (parsed.symm.trans cert.header)
  subst obj
  obtain ⟨i,s,_,ref,journalEq,verified,done,projection⟩ := cert.evidence
  have replay := verified.replay
  have rs : d.rules = Project.workspace := cert.rules
  rw [rs,journalEq,same,always_replays path] at replay
  obtain rfl := Option.some.inj replay
  rw [projection] at history budget clean
  exact ⟨(no_bypass_iff ..).mpr cut,(immutable_iff ..).mpr cut _ _ path,
    fun changed => stop_checks_data cut path changed done,now,done,history,budget,clean⟩

/-- In a two-world absence-of-receipt model, the receiver either already
performed the effect or did not. A local policy which sees the very same
observation in both cases cannot force exactly one occurrence in both.
An idempotent/queryable endpoint changes this premise. -/
theorem missing_receipt {O : Type} (obs : O) (furtherExecutions : O → Nat) :
    ¬ (0 + furtherExecutions obs = 1 ∧ 1 + furtherExecutions obs = 1) := by
  omega

namespace Demo
open Resource

def stage : List Resource.Event :=
  [.submit ⟨0,.manage (.reserve reader 1000)⟩ 10,
   .submit ⟨1,.fire reader 1 10 1000⟩ 11,
   .submit ⟨2,.manage (.receipt (ticket reader 1 11) 1000)⟩ 12,
   .submit ⟨3,.manage (.reserve editor 0)⟩ 13]
def proposal : Proposal := ⟨4,.fire editor 2 13 13⟩
def root := drive closed 2 (start closed init) stage
def published := advanceRoot closed 2 root (.submit proposal 15)

set_option maxHeartbeats 15000000 in
set_option maxRecDepth 8192 in
theorem commit_cases :
    root.revision = 4 ∧ root.last = 13 ∧ (root.world.disk doc).version = 0 ∧
    (publish closed 2 root proposal 15).isSome = true ∧
    (publish closed 2 root proposal 16).isSome = false ∧
    (publish closed 2 root proposal 12).isSome = false ∧
    published.world.disk doc = ⟨1,"checked"⟩ ∧
    (publish closed 2 (drive closed 2 published [.loseReply, .crash]) proposal 15).isSome = false := by
  decide +kernel

/-- An empty/directly rejected program is not needed for safety. This is
a real successful sequence of model operations ending in a checked store. -/
theorem usable :
    ∃ h w, Mediation.Run closed init h w ∧ w.disk doc = ⟨1,"checked"⟩ ∧
      w.guardState.phase = .stopped 17 ∧ validData w.disk := by
  have exec {xs : List Action} {u v} (h : List Frame) (path : Mediation.Run closed init h u)
      (yes : xs.foldlM (step closed) u = some v) : ∃ h', Mediation.Run closed init h' v := by
    induction xs generalizing h u with
    | nil =>
      change some u = some v at yes
      obtain rfl := Option.some.inj yes
      exact ⟨_,path⟩
    | cons a xs ih =>
      rw [List.foldlM_cons] at yes
      obtain ⟨w,ok,more⟩ := Option.bind_eq_some_iff.mp yes
      exact ih _ (.next path ok) more
  obtain ⟨w,ran,values⟩ := Option.map_eq_some_iff.mp nonvacuous
  obtain ⟨cell,phase⟩ := Prod.mk.inj values
  obtain ⟨h,path⟩ := exec [] .start ran
  exact ⟨h,w,path,cell,phase,by change (w.disk doc).data = _; rw [cell]⟩

end Demo
end Mediation
