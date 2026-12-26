import AgentGuard.L1.Runtime.OwnerProgram

/-!
Physical interface for sealed byte strings, a selector outside the page
volume and a single-use output capability. A cursor names a REQUEST,
not a frame or an operation counted by the budget. The relations below
assume atomic compare/create of an absent slot, stable bytes at a pin
and authentication of the live endpoint. A system that can restore the
witness and the external checkpoint together does not implement this API.
-/
namespace AgentGuard.L1.Runtime.Owner.Machine
open Mediation hiding Disk
open Mediation.Gateway hiding move start
open Host Slot

structure Image where
  pin : String
  bytes : String
  deriving DecidableEq, Repr

structure Media where
  cursor : Nat
  row : Nat → Image
  live : Option (String × Nat)
  pending : Option (String × String)

def current (s : Media) : Image := s.row s.cursor

def load (x : Image) := (Gate.parsePage x.bytes).toOption

def objects (x : Image) : List Object :=
  ((load x).map (fun p => p.history.objects)).getD []

structure Rep (s : Media) (d : Disk) : Prop where
  number : s.cursor = d.current
  channel : s.live.map Prod.snd = d.control.channel
  contents : ∀ i, objects (s.row i) = d.page i
  selected : ∃ page, load (current s) = some page ∧ page.history = d.control.head
  linked : Coherent d
  accepted : Chain.check d.control.head = true

def initial (image : Image) : Media := ⟨0,fun _ => image,none,none⟩

theorem init {image page} (sealedPage : load image = some page)
    (startOK : Chain.check page.history = true) (empty : page.history.entries = []) :
    Rep (initial image) (start page.history) := by
  refine ⟨rfl,rfl,?_,⟨page,sealedPage,rfl⟩,⟨by simp [start,empty],rfl⟩,startOK⟩
  intro i
  simp [objects,initial,start,sealedPage]

def staged (s : Media) (x : Image) : Media :=
  {s with row := fun n => if n = s.cursor+1 then x else s.row n}

theorem stage_private (s : Media) (x) : current (staged s x) = current s := by
  simp [staged,current]

theorem stage_rep {s d} (h : Rep s d) (x) :
    Rep (staged s x) (move d (.stage (objects x))) := by
  refine ⟨h.number,h.channel,?_,?_,preserves h.linked _,h.accepted⟩
  · intro i
    by_cases next : i = d.current+1
    · simp [move,staged,h.number,next]
    · simpa [move,staged,h.number,next] using h.contents i
  · rw [stage_private]
    exact h.selected

def connect (s : Media) (conn : String) (revision : Nat) : Media :=
  {s with live := some (conn,revision),pending := none}

def crash (s : Media) : Media := {s with live := none,pending := none}

theorem reconnect {s d} (h : Rep s d) (conn) :
    Rep (connect s conn d.control.head.tape.length) (move d .openPort) :=
  ⟨h.number,rfl,h.contents,h.selected,preserves h.linked _,h.accepted⟩

theorem crash_rep {s d} (h : Rep s d) : Rep (crash s) (move d .crash) :=
  ⟨h.number,rfl,h.contents,h.selected,preserves h.linked _,h.accepted⟩

def ready (s : Media) (q : Gate.Request) : Prop :=
  s.live = some (q.connection,q.port) ∧ s.pending = none ∧
  s.cursor = q.prior.entries.length ∧ (current s).pin = q.previous ∧
  (load (current s)).map Gate.Page.history = some q.prior ∧
  s.row (s.cursor+1) = ⟨q.next,q.bytes⟩

instance (s q) : Decidable (ready s q) := by unfold ready; infer_instance

def advanced (s : Media) (conn out : String) : Media :=
  {s with cursor := s.cursor+1,pending := some (conn,out)}

/-- Both the returned instruction and the arguments of the actual
primitive are compared. Even a matching digest with different bytes fails. -/
def cas (s : Media) (q : Gate.Request) (instruction : String) : Option Media := do
  let .select prev i pin bytes raw ← Code.readback instruction | none
  if ready s q ∧ (prev,i,pin,bytes) = (q.previous,s.cursor+1,q.next,q.bytes) ∧
      Gate.grant q = some (.select prev i pin bytes raw) then
    some (advanced s q.connection raw)
  else none

theorem cas_only {s q cmd t} (ok : cas s q cmd = some t) :
    ready s q ∧ ∃ page raw, (Gate.parsePage q.bytes).toOption = some page ∧
      Gate.valid q page = true ∧ Code.release (Gate.observed q page) = some raw ∧
      t = advanced s q.connection raw ∧
      Code.readback cmd = some (.select q.previous (s.cursor+1) q.next q.bytes raw) := by
  simp only [cas,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨c,out,yes⟩ := ok
  cases c with
  | select prev i pin bytes raw =>
    dsimp only at yes
    split at yes
    · rename_i h
      obtain ⟨live,matchTarget,good⟩ := h
      obtain ⟨page,r,parsed,valid,sent,eq⟩ := Gate.granted good
      simp only [Prod.mk.injEq] at matchTarget
      obtain ⟨rfl,rfl,rfl,rfl⟩ := matchTarget
      have agree : raw = r := (Code.Instruction.select.inj eq).2.2.2.2
      subst r
      exact ⟨live,page,raw,parsed,valid,sent,(Option.some.inj yes).symm,out⟩
    · contradiction
  | _ => contradiction

theorem primitive_refines {s d q cmd t} (h : Rep s d) (ok : cas s q cmd = some t) :
    ∃ page, (Gate.parsePage q.bytes).toOption = some page ∧
      Rep t (move d (.flip q.port q.wire q.offer (Gate.report q page))) ∧
      t.cursor = s.cursor+1 ∧ current t = ⟨q.next,q.bytes⟩ ∧
      Chain.check page.history = true ∧ page.history.entries = q.prior.entries ++ [Gate.issued q page] ∧
      (Gate.issued q page).raw = q.wire := by
  obtain ⟨⟨live,_,count,_,before,frozen⟩,page,raw,parsed,valid,_,rfl,_⟩ := cas_only ok
  obtain ⟨_,_,_,_,allow',_,_,wire,next,_⟩ := Gate.authority valid
  obtain ⟨log,input,changed,checked,_⟩ := Gate.exact_step valid
  obtain ⟨old,loadOld,history⟩ := h.selected
  rw [loadOld,Option.map_some,history] at before
  have eq : d.control.head = q.prior := Option.some.inj before
  have channel : d.control.channel = some q.port := by rw [← h.channel,live]; rfl
  have same : d.control = Gate.state q := by
    change d.control = ⟨q.prior,some q.port⟩
    rw [← eq,← channel]
  have stagedEq : d.page (d.current+1) = q.offer.objects := by
    rw [← h.number,← h.contents,frozen]
    change (((Gate.parsePage q.bytes).toOption).map (fun p => p.history.objects)).getD [] = _
    rw [parsed]
    exact changed
  have parent := (of_decide_eq_true (Bool.and_eq_true_iff.mp allow').1).2.2
  have locked : bound d q.wire q.offer = true :=
    decide_eq_true ⟨wire,stagedEq,h.number.symm.trans (count.trans parent)⟩
  have moved : move d (.flip q.port q.wire q.offer (Gate.report q page)) =
      {d with current := d.current+1,control.head := page.history} := by
    have a : allow d.control q.port q.offer (Gate.report q page) = true := by rw [same]; exact allow'
    simp [move,locked,a,eq,next]
  refine ⟨page,parsed,?_,rfl,frozen,checked,log,input⟩
  have coherent := preserves h.linked (.flip q.port q.wire q.offer (Gate.report q page))
  rw [moved] at coherent ⊢
  refine ⟨congrArg Nat.succ h.number,h.channel,h.contents,?_,coherent,checked⟩
  refine ⟨page,?_,rfl⟩
  change load (s.row (s.cursor+1)) = _
  rw [frozen]
  exact parsed

theorem freeze_wrong {s : Media} {q : Gate.Request} {cmd}
    (wrong : s.row (s.cursor+1) ≠ ⟨q.next,q.bytes⟩) : cas s q cmd = none := by
  cases eq : cas s q cmd with
  | none => rfl
  | some _ => exact (wrong (cas_only eq).1.2.2.2.2.2).elim

theorem one_successor {s q cmd t} (first : cas s q cmd = some t)
    (q' : Gate.Request) (sameParent : q'.prior.entries.length = q.prior.entries.length) (other) :
    cas t q' other = none := by
  obtain ⟨pre,_,_,_,_,_,rfl,_⟩ := cas_only first
  cases ok : cas _ q' other with
  | none => rfl
  | some _ =>
    have eq := (cas_only ok).1.2.2.1
    dsimp [advanced] at eq
    rw [pre.2.2.1,sameParent] at eq
    omega

def drain (s : Media) (conn : String) : Option (Media × String) := do
  let (peer,raw) ← s.pending
  if peer = conn ∧ s.live.map Prod.fst = some conn then
    some ({s with pending := none},raw)
  else none

theorem once {s conn t raw} (ok : drain s conn = some (t,raw)) :
    t.pending = none ∧ current t = current s ∧ ∀ c, drain t c = none := by
  simp only [drain,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨⟨a,b⟩,_,h⟩ := ok
  dsimp only at h
  split at h
  · cases h; exact ⟨rfl,rfl,fun _ => rfl⟩
  · contradiction

theorem post_crash (s : Media) (conn) :
    current (crash s) = current s ∧ drain (crash s) conn = none := ⟨rfl,rfl⟩

theorem after_selection {s q cmd t u raw} (granted : cas s q cmd = some t)
    (sent : drain t q.connection = some (u,raw)) :
    current u = ⟨q.next,q.bytes⟩ ∧
    ∃ page r, (Gate.parsePage q.bytes).toOption = some page ∧ Delivery.parse raw = some r ∧
      Delivery.check (Gate.observed q page) r = true ∧ Code.render r = some raw := by
  obtain ⟨ready',page,data,parsed,_,out,rfl,_⟩ := cas_only granted
  have live := ready'.1
  obtain ⟨r,_,checked,bytes,actual⟩ := Code.release_only out
  simp [drain,advanced,live] at sent
  obtain ⟨rfl,rfl⟩ := sent
  exact ⟨ready'.2.2.2.2.2,page,r,parsed,actual,checked,bytes⟩

end AgentGuard.L1.Runtime.Owner.Machine
