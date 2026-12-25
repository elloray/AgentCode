import AgentGuard.L1.Runtime.Closed

/-! Final statements about the finite backend and the accepted boot
transcript. These quantify over all reachable prefixes and observations. -/
namespace AgentGuard.L1.Runtime.Resources
open Mediation Mediation.Gateway Mediation.Gateway.Isolated Host
open Project.Intent

theorem present {b r h s} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (o : Object) :
    o ∈ s.volume ↔ o.key ∈ b.keys ∧ o = objectAt s.device.files o.key := by
  have inv := consistent ok path
  rw [inv.files,inv.media,snapshot,List.mem_map]
  constructor
  · rintro ⟨k,inside,rfl⟩
    exact ⟨inside,rfl⟩
  · rintro ⟨inside,eq⟩
    exact ⟨o.key,inside,eq.symm⟩

theorem immutable {b r h s o} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (found : o ∈ s.volume)
    (protectedKey : protectedPath (some (.str o.key))) :
    o = objectAt b.volume o.key := by
  have keep := (device_l1 ok path).1.immutable o.key protectedKey
  have eq := ((present ok path o).mp found).2
  exact eq.trans (by simp [objectAt,keep])

/-- An independent observer found a changed value or version on the
managed volume. Start with that observation, not an authorized event. -/
theorem write_explained {b r h s e t old new} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (go : Step b r s e t)
    (before : old ∈ s.volume) (after : new ∈ t.volume)
    (identity : new.key = old.key) (delta : new ≠ old) :
    ∃ f, e = .apply f ∧ f.source = .guest (.edit old.key old.version new.text) ∧
      new.version = old.version + 1 ∧ ¬protectedPath (some (.str old.key)) ∧
      ⟨f.port+1,old.key,⟨old.version,old.text⟩⟩ ∈ s.device.disclosed ∧
      Permitted (history s.current.gate.monitor) (describe (f.base+1) f.input) ∧
      t.device.files = updateVolume s.device.files old.key new.text := by
  have final := Physical.Runs.next (m := machine b r) (e := e) (t := t) path go
  have oldEq := ((present ok path old).mp before).2
  have newEq := ((present ok final new).mp after).2
  rw [identity] at newEq
  have changed : t.device.files old.key ≠ s.device.files old.key := by
    intro same
    have eq : objectAt t.device.files old.key = objectAt s.device.files old.key := by
      simp [objectAt,same]
    exact delta (newEq.trans (eq.trans oldEq.symm))
  have observable : Delta s.device t.device :=
    Or.inl (fun eq => changed (by rw [eq]))
  obtain ⟨p,claimed,c,ts,effect⟩ := (device_l1 ok path).2.2 _ _ go observable
  obtain ⟨x,cmd,update,read,_,allowed⟩ := effect.edit _ changed
  have src : ∃ f, e = .apply f ∧ f.port = p ∧ ts = f.base + 1 ∧
      f.source = .guest (.edit old.key (s.device.files old.key).version x) := by
    have origin := effect.origin
    rw [cmd] at origin
    cases e with
    | apply f =>
      rcases f with ⟨ep,rev,id,o⟩
      cases o with
      | guest a =>
        cases a <;> simp [Host.source,Frame.inlet,Action.input] at origin
        rcases origin with ⟨rfl,⟨rfl,rfl,rfl,rfl⟩,rfl⟩
        exact ⟨_,rfl,rfl,rfl,rfl⟩
      | approval => contradiction
    | _ => contradiction
  obtain ⟨f,rfl,rfl,rfl,origin⟩ := src
  have oldV := congrArg Object.version oldEq
  have oldT := congrArg Object.text oldEq
  have newV := congrArg Object.version newEq
  have newT := congrArg Object.text newEq
  simp only [objectAt] at oldV oldT
  simp [objectAt,update,updateVolume,put] at newV newT
  refine ⟨f,rfl,by rw [oldV,newT,origin],by rw [oldV,newV],allowed,?_,?_,by rw [newT,update]⟩
  · rw [oldV,oldT]
    exact read
  · rw [Frame.input,origin]
    rw [cmd] at effect
    exact effect.authorized

theorem reserved_immutable {b r h s k} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (reserved : Names.reserved k = true) :
    s.device.files k = b.volume k := by
  induction path with
  | boot init => subst_vars; rfl
  | @next _ s e t path step ih =>
    change Step b r s e t at step
    cases step with
    | direct held => exact (no_direct ok _ held).elim
    | @apply f post waiting =>
      have scope := (granted (ready_binding (consistent ok path) waiting)).1.2.2.2
      change (physical s.device f).files k = _
      unfold physical
      cases src : f.source with
      | approval => exact ih
      | guest act =>
        cases act with
        | edit target version text =>
          have different : k ≠ target := by
            intro eq
            subst target
            simp [src,inScope,reserved] at scope
          simpa [updateVolume,put,different] using ih
        | _ => exact ih
    | _ => exact ih

theorem single_identity {b r h s x y} (ok : r.valid = true) (accepted : b.valid = true)
    (path : Physical.Runs (machine b r) h s) (a : x ∈ s.volume) (c : y ∈ s.volume)
    (same : x.key.toLower = y.key.toLower) : x = y := by
  obtain ⟨kx,xv⟩ := (present ok path x).mp a
  obtain ⟨ky,yv⟩ := (present ok path y).mp c
  have eq := Names.no_path_alias (Setup.accepted accepted) kx ky same
  exact xv.trans (by rw [eq]; exact yv.symm)

theorem complete_installation {boot b init} (accepted : Wire.boot boot = some (b,init)) :
    ∃ r seen evidence,
      ((Text.parse boot).bind Wire.parseBoot).toOption = some (b,r,seen,evidence) ∧
      evidence.measured = evidence.approved ∧ Installation.WellFormed evidence.approved ∧
      r.valid = true ∧ b.valid = true ∧ init = initial b ∧
      Nonempty (Physical.Certificate (machine b r) b.volume) ∧
      ∀ h s, Physical.Runs (machine b r) h s →
        Physical.Prefix b.volume h s.device ∧ (s.trace.map Frame.base).Nodup ∧
        (∀ o ∈ s.volume, protectedPath (some (.str o.key)) → o = objectAt b.volume o.key) ∧
        (∀ k, Names.reserved k = true → s.device.files k = b.volume k) ∧
        (∀ x ∈ s.volume, ∀ y ∈ s.volume, x.key.toLower = y.key.toLower → x = y) ∧
        (∀ e t, Step b r s e t → Delta s.device t.device →
          ∃ n k c ts, Physical.Effect s.device t.device (project s) (source e) n k c ts) := by
  obtain ⟨r,seen,ev,parsed,equal,pins,valid,_,setup,_,started⟩ := Wire.measured_boot accepted
  exact ⟨r,seen,ev,parsed,equal,pins,valid,setup,started,(certificate_iff ..).mpr valid,
    fun _ _ path => ⟨(device_l1 valid path).1,(unique_effects valid path).1,
      fun _ found => immutable valid path found,fun _ => reserved_immutable valid path,
      fun _ a _ c => single_identity valid setup path a c,(device_l1 valid path).2.2⟩⟩

end AgentGuard.L1.Runtime.Resources
