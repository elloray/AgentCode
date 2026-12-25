import AgentGuard.L1.Runtime.Service

namespace AgentGuard.L1.Runtime
open Mediation Mediation.Gateway Mediation.Gateway.Isolated

theorem isolated {r : Isolation} (ok : r.valid = true) (k : Power) :
    Confined (r.layout k) ∧ r.closed k = true := by
  have inside : k ∈ [Power.files,.network,.git,.control,.inherited,.process,.anchor] := by
    cases k <;> simp
  have cut := (check_iff _).mp ((List.all_eq_true.mp ok) k inside)
  refine ⟨cut,?_⟩
  cases h : r.closed k with
  | true => rfl
  | false =>
    have bad : CanHold (r.layout k) 1 :=
      .copy (a := 0) (.root (by simp [Isolation.layout])) (by simp [Isolation.layout,h])
    have impossible := cut _ bad
    simp [Isolation.layout] at impossible

theorem boot_verified {b r seen s} (ok : startup b r seen = some s) :
    (∀ k, Confined (r.layout k) ∧ r.closed k = true) ∧
    b.valid = true ∧ seen = snapshot b (origin b) ∧ s = initial b := by
  simp only [startup,Option.ite_none_right_eq_some,Bool.and_eq_true,decide_eq_true_eq,
    Option.some.injEq] at ok
  exact ⟨isolated ok.1.1.1,ok.1.1.2,ok.1.2,ok.2.symm⟩

theorem inlet_bound (f : Frame) : decode f.inlet = some (f.input,f.base+1) := by
  rcases f with ⟨e,b,p,o⟩
  cases o with
  | guest a => cases a <;> rfl
  | approval => rfl

theorem no_client_approval {f : Frame} {act} (guest : f.source = .guest act) (br : String) :
    f.input ≠ .operator br := by
  cases act <;> simp [Frame.input,guest,Action.input]

theorem granted {b s f t} (ok : grant b s f = some t) :
    fresh b s f ∧ commit s.gate f.input (f.base+1) = some t.gate ∧
    t.serial = s.serial+1 ∧ t.port = f.port ∧ t.consent = consentAfter s f.source := by
  simp only [grant,Option.ite_none_right_eq_some,Option.map_eq_some_iff] at ok
  obtain ⟨valid,g,go,rfl⟩ := ok
  exact ⟨valid,go,rfl,rfl,rfl⟩

theorem release {b s r t} (ok : tick b s r = (t,.issued)) :
    ∃ f, s.lock = .ready ∧ r = .prepare f (snapshot b s.live) ∧
      grant b s.live f = some t.live ∧ t.lock = .pending f := by
  unfold tick at ok
  split at ok
  · rename_i f before ready
    split at ok
    · rename_i matching
      split at ok
      · cases (Prod.mk.inj ok).2
      · rename_i next go
        obtain rfl := (Prod.mk.inj ok).1
        exact ⟨f,ready,by rw [matching],go,rfl⟩
    · cases (Prod.mk.inj ok).2
  · split at ok <;> cases (Prod.mk.inj ok).2
  · split at ok <;> cases (Prod.mk.inj ok).2
  · cases (Prod.mk.inj ok).2

theorem acknowledged {b s r t} (ok : tick b s r = (t,.confirmed)) :
    ∃ f, s.lock = .pending f ∧ r = .confirm f (snapshot b s.live) ∧
      t = ⟨s.live,.ready⟩ := by
  unfold tick at ok
  split at ok
  · split at ok
    · split at ok <;> cases (Prod.mk.inj ok).2
    · cases (Prod.mk.inj ok).2
  · rename_i f ack after pending
    split at ok
    · rename_i matching
      exact ⟨f,pending,by rw [matching.1,matching.2],(Prod.mk.inj ok).1.symm⟩
    · cases (Prod.mk.inj ok).2
  · split at ok <;> cases (Prod.mk.inj ok).2
  · cases (Prod.mk.inj ok).2

theorem observation {b s now t} (ok : tick b s (.inspect now) = (t,.checked)) :
    s.lock = .ready ∧ now = snapshot b s.live ∧ t = s := by
  cases h : s.lock <;> simp [tick,h,freeze] at ok
  split at ok
  · exact ⟨rfl,by assumption,(Prod.mk.inj ok).1.symm⟩
  · cases (Prod.mk.inj ok).2

theorem silent {b s r t tag} (eq : tick b s r = (t,tag)) (no : tag ≠ .issued) :
    t.live = s.live := by
  unfold tick at eq
  split at eq
  · split at eq
    · split at eq
      · exact (Prod.mk.inj eq).1 ▸ rfl
      · exact (no (Prod.mk.inj eq).2.symm).elim
    · exact (Prod.mk.inj eq).1 ▸ rfl
  · split at eq <;> exact (Prod.mk.inj eq).1 ▸ rfl
  · split at eq <;> exact (Prod.mk.inj eq).1 ▸ rfl
  · exact (Prod.mk.inj eq).1 ▸ rfl

theorem frozen_closed {s : Runner} (h : s.lock = .frozen) (b r) :
    tick b s r = (s,.fault) := by
  cases s
  simp_all [tick,freeze]

theorem single_flight {s : Runner} {f} (h : s.lock = .pending f) (b r) :
    (tick b s r).2 ≠ .issued := by
  cases eq : tick b s r with
  | mk t tag =>
    intro yes
    change tag = _ at yes
    subst tag
    obtain ⟨_,ready,_⟩ := release eq
    rw [h] at ready
    contradiction

def view (s : Runner) : Node := ⟨s.live.gate,[0]⟩

def inlet (b : Setup) (s : Runner) (r : Request) : Inlet :=
  match r,(tick b s r).2 with
  | .prepare f _,.issued => f.inlet
  | _,_ => .idle

def system (b : Setup) : Physical.System Runner Request where
  initial s := s = Runtime.initial b
  step s r t := (tick b s r).1 = t
  source := inlet b
  data s := s.live.gate.items
  phase s := s.live.gate.monitor.phase

theorem simulation (b : Setup) (s : Runner) (r : Request) :
    view (tick b s r).1 = serve (view s) (inlet b s r) := by
  unfold inlet
  cases eq : tick b s r with
  | mk t tag =>
    by_cases issued : tag = .issued
    · subst tag
      obtain ⟨f,_,rfl,go,_⟩ := release eq
      have c := (granted go).2.1
      have once := single (s := view s) (by rfl) f.inlet
      have gate : (serve (view s) f.inlet).gate = t.live.gate := by
        rw [once.2,mapped,inlet_bound]
        simp [Gateway.attempt,view,c]
      exact Node.mk.injEq .. |>.mpr ⟨gate.symm,once.1.symm⟩
    · have unchanged := silent eq issued
      cases tag <;> cases r <;> simp_all only [not_true_eq_false,view,serve,decode]

def certificate (b : Setup) : Physical.Certificate (system b) b.volume where
  view := Runtime.view
  init := by intro s eq; rw [show s = initial b from eq]; rfl
  observe := by intros; exact ⟨rfl,rfl⟩
  step := by
    intro h s r t _ eq
    rw [← show (tick b s r).1 = t from eq]
    exact simulation b s r

theorem reachable {b h s} (path : Physical.Runs (system b) h s) :
    Possible b.volume s.live.gate := by
  have eq := Physical.corresponds (certificate b) path
  change view s = _ at eq
  change Possible b.volume (view s).gate
  rw [eq]
  exact Isolated.reachable _ _

theorem deployed {b h s} (path : Physical.Runs (system b) h s) :
    Physical.Prefix b.volume h s.live.gate.items ∧
    (∀ now, s.live.gate.monitor.phase = .stopped now → s.live.gate.items.files ≠ b.volume →
        passed s.live.gate.items.files) ∧
    ∀ r t, (tick b s r).1 = t → Delta s.live.gate.items t.live.gate.items →
      ∃ n k c ts, Physical.Effect s.live.gate.items t.live.gate.items
        (view s) (inlet b s r) n k c ts :=
  Physical.l1 (certificate b) path

end AgentGuard.L1.Runtime
