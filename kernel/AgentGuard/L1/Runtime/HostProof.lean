import AgentGuard.L1.Runtime.Host

namespace AgentGuard.L1.Runtime.Host
open Mediation Mediation.Gateway Mediation.Gateway.Isolated

def project (s : World) : Node := ⟨s.current.gate,[0]⟩

theorem actual_step {b r h s e t} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (step : Step b r s e t) :
    project t = serve (project s) (source e) := by
  cases step with
  | @apply f post pending =>
    have g := ready_binding (consistent ok path) pending
    have once := single (s := project s) (by rfl) f.inlet
    have eq : (serve (project s) f.inlet).gate = post.gate := by
      rw [once.2,mapped,inlet_bound]
      simp [Gateway.attempt,project,(granted g).2.1]
    exact Node.mk.injEq .. |>.mpr ⟨eq.symm,once.1.symm⟩
  | direct held => exact False.elim (no_direct ok _ held)
  | _ => rfl

def implementation (b : Setup) (r : Isolation) (ok : r.valid = true) :
    Physical.Certificate (machine b r) b.volume where
  view := project
  init := by intro s eq; rw [show s = begin b from eq]; rfl
  observe := fun _ _ path => ⟨(consistent ok path).media,rfl⟩
  step := fun _ _ _ _ path go => actual_step ok path go

/-- This conclusion uses device changes before receipt validation and
includes every prefix of a crashed run. There is no premise that a log
was complete or a final state was reached. -/
theorem device_l1 {b r h s} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) :
    Physical.Prefix b.volume h s.device ∧
    (∀ now, s.current.gate.monitor.phase = .stopped now → s.device.files ≠ b.volume →
        passed s.device.files) ∧
    ∀ e t, Step b r s e t → Delta s.device t.device →
      ∃ n k c ts, Physical.Effect s.device t.device (project s) (source e) n k c ts :=
  Physical.l1 (implementation b r ok) path

theorem leak_impossible {b r} (cert : Physical.Certificate (machine b r) b.volume)
    (k : Power) : r.closed k = true := by
  cases hk : r.closed k with
  | true => rfl
  | false =>
    let s := begin b
    let bad := {s with device := empty (updateVolume b.volume "AGENTS.md" "x")}
    have boot : Physical.Runs (machine b r) [] s := .boot rfl
    have leak : CanHold (r.layout k) 1 :=
      .copy (a := 0) (.root (by simp [Isolation.layout])) (by simp [Isolation.layout,hk])
    have step : (machine b r).step s (.direct k) bad := Step.direct leak
    have same := (Physical.no_hidden_step cert boot step rfl).1
    exact (put_changes b.volume.atKey "AGENTS.md" "x"
      (congrArg (fun a => a.files "AGENTS.md") same)).elim

theorem certificate_iff (b : Setup) (r : Isolation) :
    Nonempty (Physical.Certificate (machine b r) b.volume) ↔ r.valid = true := by
  constructor
  · rintro ⟨cert⟩
    refine List.all_eq_true.mpr (fun k _ => (check_iff _).mpr ?_)
    intro p held
    cases held with
    | root h => exact h
    | @copy a _ _ edge => simp [Isolation.layout,leak_impossible cert k] at edge
  · intro ok
    exact ⟨implementation b r ok⟩

theorem issued_before_effect {b r h s f t} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (go : Step b r s (.apply f) t) :
    s.stage = .pending f t.current ∧ grant b s.current f = some t.current ∧
    t.trace = s.trace ++ [f] ∧ t.volume = backend s.volume f.source ∧
    t.current.serial = f.base + 1 := by
  cases go with
  | apply pending =>
    have g := ready_binding (consistent ok path) pending
    exact ⟨pending,g,rfl,rfl,(granted g).2.2.1.trans (by rw [(granted g).1.2.1])⟩

theorem checked_media {b r h s f observed t} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s)
    (go : Step b r s (.acknowledge f observed) t) :
    s.stage = .applied f ∧ observed = s.volume ∧ t.stage = .checked f := by
  cases go with
  | acknowledge pending eq =>
    obtain ⟨_,waiting,binding,_⟩ := acknowledged eq
    obtain rfl := Lock.pending.inj waiting
    obtain ⟨rfl,rfl⟩ := Request.confirm.inj binding
    exact ⟨pending,(consistent ok path).files.symm,rfl⟩

theorem frozen_halts {b r s e t} (ok : r.valid = true) (freeze : s.stage = .frozen)
    (go : Step b r s e t) : t = s := by
  cases go with
  | direct held => exact (no_direct ok _ held).elim
  | disconnect => cases s; simp_all [crash]
  | idle => rfl
  | _ => grind

theorem ambiguous_crash {s : World}
    (unknown : (∃ f t, s.stage = .pending f t) ∨ (∃ f, s.stage = .applied f) ∨
      (∃ f, s.stage = .checked f) ∨ (∃ f, s.stage = .recorded f)) :
    crash s.stage = .frozen := by
  rcases unknown with ⟨_,_,h⟩|⟨_,h⟩|⟨_,h⟩|⟨_,h⟩ <;> rw [h] <;> rfl

theorem finalization_no_effect {b r s t} (go : Step b r s .finish t) :
    t.device = s.device ∧ t.trace = s.trace ∧ t.volume = s.volume ∧
    t.current = s.current ∧ t.stage = .ready := by
  cases go
  exact ⟨rfl,rfl,rfl,rfl,rfl⟩

theorem trace_only_grows {b r s e t} (ok : r.valid = true) (go : Step b r s e t) :
    s.trace <+: t.trace := by
  cases go with
  | direct held => exact (no_direct ok _ held).elim
  | apply => exact ⟨_,rfl⟩
  | _ => exact ⟨[],by simp⟩

end AgentGuard.L1.Runtime.Host
