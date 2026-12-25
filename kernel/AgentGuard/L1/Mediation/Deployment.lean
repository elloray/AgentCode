import AgentGuard.L1.Mediation.Budget

/-!
Interface to a lower machine. A state may contain any amount of hidden
data. Its event relation must cover every effect boundary, including those
outside the proxy. The observation function describes the actual store.
Handles are stable in this fragment; several handles can name one object.
Code that can rebind names needs a separate resolution and lifetime proof.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

namespace Deployment

structure Machine (S E O : Type) where
  boots : S → Prop
  transition : S → E → S → Prop
  cell : S → O → Cell
  mustKeep : O → Prop

inductive MayReach {S E O} (m : Machine S E O) : S → Prop where
  | start {s} : m.boots s → MayReach m s
  | next {s t e} : MayReach m s → m.transition s e t → MayReach m t

/-- Specify these maps independently of the judgment to be proved. The
decoder must use authenticated delivery data. None denotes a private step.
No field says that transitions are permitted, or even logged. -/
structure Implements {S E O} (m : Machine S E O) (b : Disk) (ttl : Nat) where
  view : S → Device.Vault
  object : O → Key
  delivery : S → E → Option Device.Delivery
  boot : ∀ s, m.boots s → view s = Device.init b
  covers : ∀ o, m.mustKeep o → Project.Intent.protectedPath (some (.str (object o)))
  observe : ∀ s, MayReach m s → ∀ o, m.cell s o = (view s).root.world.disk (object o)
  refine : ∀ s e t, MayReach m s → m.transition s e t →
    view t = match delivery s e with
             | none => view s
             | some a => Device.serve ttl (view s) a

theorem prefix_run {S E O m b ttl s} (impl : Implements (m : Machine S E O) b ttl)
    (path : MayReach m s) : ∃ xs, Device.run b ttl xs = impl.view s := by
  induction path with
  | start init => exact ⟨[],(impl.boot _ init).symm⟩
  | @next s t e path step ih =>
    obtain ⟨xs,prior⟩ := ih
    rw [impl.refine s e t path step]
    cases a : impl.delivery s e with
    | none => exact ⟨_,prior⟩
    | some d =>
      refine ⟨xs ++ [d],?_⟩
      simp only [Device.run,List.foldl_append,List.foldl_cons,List.foldl_nil] at prior ⊢
      rw [prior]

theorem immutable {S E O m b ttl s} (impl : Implements (m : Machine S E O) b ttl)
    (path : MayReach m s) (o : O) (protectedObject : m.mustKeep o) :
    m.cell s o = b (impl.object o) := by
  obtain ⟨xs,eq⟩ := prefix_run impl path
  rw [impl.observe s path o,← eq]
  exact (Device.faithful b ttl xs).2 _ (impl.covers o protectedObject)

/-- Purposefully starts at a physical delta. The mapped port is the
principal, the object ID is fixed, the resulting bytes and version agree,
and the matching dispatch appears at the front of the current log. -/
theorem effect {S E O m b ttl s t e} (impl : Implements (m : Machine S E O) b ttl)
    (path : MayReach m s) (next : m.transition s e t) (o : O)
    (delta : m.cell t o ≠ m.cell s o) :
    ∃ port p now h n ts, impl.delivery s e = some (.arrive port p now) ∧
      Mediation.Run Device.wiring b h (impl.view s).root.world ∧
      Accounted h (impl.view s).root.world (Resource.stamp now (Device.identify port p.command))
        (impl.view t).root.world (impl.object o) (port+1) (m.cell t o).data n ts now ∧
      (m.cell t o).version = (m.cell s o).version + 1 ∧ now ≤ ts + ttl ∧
      (impl.view t).log =
          .dispatch (ticket ⟨port+1,impl.object o,.write (m.cell s o).version (m.cell t o).data⟩
            n ts) now :: (impl.view s).log := by
  obtain ⟨xs,eq⟩ := prefix_run impl path
  have act := impl.refine _ _ _ path next
  rw [impl.observe t (.next path next) o,impl.observe s path o,act,← eq] at delta ⊢
  cases a : impl.delivery s e with
  | none => rw [a] at delta; exact False.elim (delta rfl)
  | some d =>
    rw [a] at delta
    cases d with
    | arrive port p now =>
      obtain ⟨h,x,n,ts,prior,proof,age,_,_,log⟩ :=
        Device.accounted b ttl xs port p now (impl.object o) delta
      refine ⟨port,p,now,h,n,ts,rfl,prior,?_,proof.version,age,?_⟩
      · simp only [Device.serve,proof.data]; exact proof
      · simp only [Device.serve,proof.data]; exact log
    | _ => exact False.elim (delta rfl)

/-- A physical alteration behind an event classified as private would
refute the deployment certificate. A simulation of log entries alone
would miss this obligation. -/
theorem private_unchanged {S E O m b ttl s t e} (impl : Implements (m : Machine S E O) b ttl)
    (path : MayReach m s) (next : m.transition s e t) (invisible : impl.delivery s e = none)
    (o : O) : m.cell t o = m.cell s o := by
  apply Classical.byContradiction
  intro diff
  obtain ⟨_,_,_,_,_,_,seen,_⟩ := effect impl path next o diff
  rw [invisible] at seen
  contradiction

end Deployment

namespace Deployment.Queue

/-- A nonempty implementation with hidden state, arbitrary message
duplication, delay, discard, reordering and multiple stable handles.
No client can install a new vault by putting bytes in the queue. -/
structure Box where
  vault : Device.Vault
  pending : List Device.Delivery

structure Handle where
  name : Key
  index : Nat

inductive Input where
  | offer (d : Device.Delivery)
  | discard (idx : Nat)
  | deliver (idx : Nat)

def select (s : Box) : Input → Option Device.Delivery
  | .deliver n => s.pending[n]?
  | _ => none

def tick (ttl : Nat) (s : Box) : Input → Box
  | .offer d => {s with pending := d::s.pending}
  | .discard i => {s with pending := s.pending.eraseIdx i}
  | .deliver i =>
    match s.pending[i]? with
    | none => s
    | some a => {s with vault := Device.serve ttl s.vault a}

def reset (b : Disk) : Box := ⟨Device.init b,[]⟩

def machine (b : Disk) (ttl : Nat) : Machine Box Input Handle where
  boots s := s = reset b
  transition s i t := tick ttl s i = t
  cell s h := s.vault.root.world.disk h.name
  mustKeep h := Project.Intent.protectedPath (some (.str h.name))

def certificate (b : Disk) (ttl : Nat) : Implements (machine b ttl) b ttl where
  view := Box.vault
  object := Handle.name
  delivery := select
  boot s same := by change _ = reset _ at same; rw [same]; rfl
  covers _ h := h
  observe _ _ _ := rfl
  refine s i t _ go := by
    change tick ttl s i = t at go
    subst t
    cases i with
    | deliver idx => simp only [tick,select]; cases s.pending[idx]? <;> rfl
    | _ => rfl

theorem reached (b : Disk) (ttl : Nat) (xs : List Input) :
    MayReach (machine b ttl) (xs.foldl (tick ttl) (reset b)) := by
  have all (s : Box) (prior : MayReach (machine b ttl) s) (ys : List Input) :
      MayReach (machine b ttl) (ys.foldl (tick ttl) s) := by
    induction ys generalizing s with
    | nil => exact prior
    | cons e l ih => exact ih _ (.next (e := e) prior rfl)
  exact all _ (.start rfl) xs

theorem all_schedules (b : Disk) (ttl : Nat) (xs : List Input) (o : Key)
    (keep : Project.Intent.protectedPath (some (.str o))) :
    (xs.foldl (tick ttl) (reset b)).vault.root.world.disk o = b o :=
  immutable (certificate b ttl) (reached b ttl xs) ⟨o,0⟩ keep

/-- The good program also executes through this queue. -/
theorem realizable (ttl : Nat) (ds : List Device.Delivery) (s : Box) :
    ((ds.flatMap fun d => [Input.offer d,.deliver 0]).foldl (tick ttl) s).vault =
      ds.foldl (Device.serve ttl) s.vault := by
  induction ds generalizing s with
  | nil => rfl
  | cons d rest ih =>
    simp only [List.flatMap_cons,List.cons_append,List.nil_append,List.foldl_cons]
    rw [ih]
    rfl

end Deployment.Queue

end Mediation
