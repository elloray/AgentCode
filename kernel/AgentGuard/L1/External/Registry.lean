import AgentGuard.L1.External.Binary

/-! A single independent, non-rollbackable controller per registration.
Changing or revoking a lease disconnects the channel and burns the mailbox.
Neither the cursor nor the project budget is reset. A full restore is a
new *desktop*, never a new controller. Missing durable state means stop. -/
namespace AgentGuard.L1.Runtime.External.Registry
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine
open Mediation Mediation.Gateway Host

structure Frame where
  domain : String
  generation : A64.Word
  input : Effects.Input
  image : List UInt8
  normal : Bool

structure Device where
  epoch : Nat
  enabled : Bool
  store : Media

inductive Op where
  | rotate (enable : Bool)
  | restoreDesktop (untrusted : String)
  | receive (f : Frame)

def bound (f : Frame) : Prop :=
  match f.input with
  | .propose c _ _ => c.domain = f.domain ∧ c.generation = f.generation
  | _ => True

instance (f : Frame) : Decidable (bound f) := by
  unfold bound
  cases f.input <;> simp only <;> infer_instance

def live (domain : String) (s : Device) (f : Frame) : Prop :=
  s.enabled = true ∧ f.domain = domain ∧ f.generation.toNat = s.epoch ∧
  bound f ∧ f.image = A64.bytes ∧ f.normal = true

instance (domain s f) : Decidable (live domain s f) := by unfold live; infer_instance

def advance (domain : String) (s : Device) : Op → Device
  | .rotate on => ⟨s.epoch + 1,on,crash s.store⟩
  | .restoreDesktop _ => s
  | .receive f => if live domain s f then
      {s with store := Binary.mediated f.image f.normal s.store f.input}
    else s

def lower (domain : String) (s : Device) : Op → Effects.Input
  | .rotate _ => .disconnect
  | .restoreDesktop x => .rewriteDesktop x
  | .receive f => if live domain s f then f.input else .rewriteDesktop ""

theorem step_refinement (domain s op) :
    (advance domain s op).store = Effects.applyStore s.store (lower domain s op) := by
  cases op with
  | receive f =>
    simp only [advance,lower]
    split
    · rename_i h
      rw [Binary.refinement]
      have eq := h.2.2.2.2.1
      have ok := h.2.2.2.2.2
      cases h' : f.input <;> simp [Binary.filterEvent,eq,ok]
    · rfl
  | _ => rfl

theorem rejected {domain s f} (bad : ¬ live domain s f) :
    advance domain s (.receive f) = s ∧ lower domain s (.receive f) = .rewriteDesktop "" :=
  by simp [advance,lower,bad]

theorem exhaustion {domain s} (full : 2^64 ≤ s.epoch) (f) :
    advance domain s (.receive f) = s := by
  apply (rejected (domain:=domain) (s:=s) (f:=f) ?_).1
  intro valid
  have limit := f.generation.isLt
  have eq := valid.2.2.1
  omega

theorem revoked {domain s} (off : s.enabled = false) (f) :
    advance domain s (.receive f) = s ∧ lower domain s (.receive f) = .rewriteDesktop "" :=
  rejected (by simp [live,off])

theorem disconnects (d s on) :
    let t := advance d s (.rotate on)
    t.store.live = none ∧ t.store.pending = none ∧
    t.store.cursor = s.store.cursor ∧ t.store.row = s.store.row ∧ t.epoch = s.epoch + 1 :=
  ⟨rfl,rfl,rfl,rfl,rfl⟩

structure Run where
  domain : String
  seed : Machine.Execution
  choose : Nat → Device → Op

def device (r : Run) : Nat → Device
  | 0 => ⟨0,true,Machine.initial r.seed.image⟩
  | i+1 => advance r.domain (device r i) (r.choose i (device r i))

def event (r : Run) (n) := r.choose n (device r n)
def asSystem (r : Run) : Effects.System :=
  ⟨r.seed,"",fun i _ => lower r.domain (device r i) (event r i)⟩

theorem simulates (r n) : (device r n).store = Effects.disk (asSystem r) n := by
  induction n with
  | zero => rfl
  | succ i ih =>
    change (advance r.domain (device r i) (event r i)).store =
      Effects.applyStore (Effects.disk (asSystem r) i) (lower r.domain (device r i) (event r i))
    rw [step_refinement,ih]

theorem monotone {r : Run} {i j : Nat} (le : i ≤ j) :
    (device r i).epoch ≤ (device r j).epoch := by
  induction le with
  | refl => exact Nat.le_refl _
  | @step n _ ih =>
    apply Nat.le_trans ih
    rw [device]
    cases r.choose n (device r n) with
    | receive => simp only [advance]; split <;> exact Nat.le_refl _
    | rotate => exact Nat.le_succ _
    | _ => exact Nat.le_refl _

/-- A frame valid at the time of rekeying is fenced forever, for reads,
pending sends and commits alike, even after re-enabling the client. -/
theorem old_frame {r : Run} {i j : Nat} {on f} (rotate : event r i = .rotate on)
    (earlier : f.generation.toNat ≤ (device r i).epoch) (later : i < j) :
    advance r.domain (device r j) (.receive f) = device r j ∧
    lower r.domain (device r j) (.receive f) = .rewriteDesktop "" := by
  apply rejected
  intro h
  have grows := monotone (r:=r) (i:=i+1) (j:=j) later
  change (advance r.domain (device r i) (event r i)).epoch ≤ _ at grows
  rw [rotate,advance] at grows
  have clash := h.2.2.1
  exact Nat.not_succ_le_self _ (Nat.le_trans grows (clash ▸ earlier))

theorem received {r i c b fault}
    (seen : Effects.event (asSystem r) i = .propose c b fault) :
    ∃ f, event r i = .receive f ∧ live r.domain (device r i) f ∧ f.input = .propose c b fault ∧
      c.domain = r.domain ∧ c.generation.toNat = (device r i).epoch ∧
      f.image = A64.bytes ∧ f.normal = true := by
  change lower r.domain (device r i) (event r i) = _ at seen
  cases h : event r i with
  | receive f =>
    rw [h,lower] at seen
    split at seen
    · rename_i ok
      have ok' := ok
      obtain ⟨_,dom,g,bnd,eq,normal⟩ := ok'
      rw [bound,seen] at bnd
      exact ⟨f,rfl,ok,seen,bnd.1.trans dom,
        (congrArg BitVec.toNat bnd.2).trans g,eq,normal⟩
    · contradiction
  | _ => rw [h,lower] at seen; contradiction

def files (r : Run) (n : Nat) := objects (current (device r n).store)

theorem view (r i) : files r i = Effects.files (asSystem r) i := by
  rw [files,simulates]; rfl

theorem preserved {r : Run} {o : Object} (h : o ∈ files r 0)
    (key : Names.reserved o.key = true) (n) :
    o ∈ files r n ∧ ∀ x ∈ files r n, x.key.toLower = o.key.toLower → x = o := by
  rw [view] at h ⊢
  exact Effects.protected_key h key n

theorem durable_and_bounded (r : Run) {i j : Nat} (le : i ≤ j) :
    Retains (device r i).store (device r j).store ∧
    ∃ p, load (current (device r j).store) = some p ∧ Chain.check p.history = true ∧
      p.history.spent ≤ 100 ∧ p.history.entries.length = (device r j).store.cursor := by
  rw [simulates,simulates]
  exact ⟨Effects.stays (asSystem r) le,Effects.history_checked _ _⟩

end AgentGuard.L1.Runtime.External.Registry
