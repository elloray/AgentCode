import AgentGuard.L1.Runtime.Wire
import AgentGuard.L1.Runtime.Program

namespace AgentGuard.L1.Runtime.Closed
open Mediation.Gateway Mediation.Gateway.Isolated Host

def ready (s : Host.World) : Runner := ⟨s.current,.ready⟩
def post (b : Setup) (s : Host.World) (line : String) := (Wire.route b (ready s) line).1
def message (b : Setup) (s : Host.World) (line : String) := (Wire.route b (ready s) line).2

def issued (s : Host.World) (f : Frame) (t : Runner) : Host.World :=
  {s with stage := .issued f t.live}

theorem from_wire {b r h s line} (valid : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (idle : s.stage = .ready)
    (release : (message b s line).getObjVal? "status" = .ok (.str "issued")) :
    ∃ f, Dispatch b (ready s) (post b s line) (Wire.decode line) f ∧
      (message b s line).getObjVal? "frame" = .ok (Wire.encodeFrame f) ∧
      (message b s line).getObjVal? "files" =
        .ok (toJson ((backend s.volume f.source).map Wire.encodeObject)) ∧
      Step b r s (.prepare f s.volume) (issued s f (post b s line)) := by
  have inv := consistent valid path
  obtain ⟨_,prior⟩ := controller_reachable inv.history
  obtain ⟨f,dispatch,frame,after⟩ := Wire.issued (line := line) prior release
  refine ⟨f,dispatch,frame,?_,?_⟩
  · rw [inv.files]; exact after
  · have eq : tick b (ready s) (Wire.decode line) = (post b s line,.issued) := by
      unfold message post Wire.route at *
      cases hx : tick b (ready s) (Wire.decode line) with
      | mk t tag =>
        rw [hx] at release
        cases tag <;> first | rfl | simp [Wire.render,Wire.report,Json.getObjVal?] at release
    rw [dispatch.before] at eq
    rw [inv.files]
    exact Step.prepare idle eq

/-- Production integration result. For any reachable state and any raw
request on the private pipe, the issued frame binds to the computed
device effect. Every error prefix, and the complete generated transaction,
are covered. No final-success or transcript-completeness premise. -/
theorem production {b r h s line} (valid : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (idle : s.stage = .ready)
    (release : (message b s line).getObjVal? "status" = .ok (.str "issued")) :
    ∃ f, (message b s line).getObjVal? "frame" = .ok (Wire.encodeFrame f) ∧
      (message b s line).getObjVal? "files" =
        .ok (toJson ((backend s.volume f.source).map Wire.encodeObject)) ∧
      fresh b s.current f ∧
      Project.Intent.Permitted (history s.current.gate.monitor) (describe (f.base+1) f.input) ∧
      (∀ ops seen t, ops <+: Program.code →
        Program.Runs b r f seen (issued s f (post b s line)) ops t →
        ops.count .apply ≤ 1 ∧ (∃ h', Physical.Prefix b.volume h' t.device) ∧
        (t.trace.map Frame.base).Nodup ∧ t.volume = snapshot b t.current) ∧
      (∀ seen t, Program.Runs b r f seen (issued s f (post b s line)) Program.code t →
        t.trace = s.trace ++ [f] ∧ t.device = physical s.device f ∧
        t.volume = backend s.volume f.source ∧ seen = t.volume ∧
        t.stage = .ready ∧ grant b s.current f = some t.current) := by
  obtain ⟨f,dispatch,frame,after,prep⟩ := from_wire valid path idle release
  have before := Physical.Runs.next (m := machine b r) (e := .prepare f s.volume)
    (t := issued s f (post b s line)) path prep
  exact ⟨f,frame,after,dispatch.binding,dispatch.permitted,
    fun _ _ _ part run => Program.prefix_safe valid before part run,
    fun _ _ run => Program.commit_exact (s := issued s f (post b s line)) valid before run⟩

end AgentGuard.L1.Runtime.Closed
