import AgentGuard.L1.Runtime.OwnerClosure

/-!
Byte-level durability and provenance through arbitrary delays, rejected
attempts, staging, reconnections and process failures. These are properties
of the single authoritative media interface. Replacing the whole witness
with an older copy is deliberately not a legal transition of that interface.
-/
namespace AgentGuard.L1.Runtime.Owner.Machine
open Mediation hiding Disk
open Mediation.Gateway hiding move start
open Host Slot

/-- The selected prefix includes the exact bytes as well as the pins.
At a fixed cursor an existing mailbox may be consumed or lost, never minted. -/
structure Retains (s t : Media) : Prop where
  grows : s.cursor ≤ t.cursor
  sealed : ∀ n, n ≤ s.cursor → t.row n = s.row n
  token : t.cursor = s.cursor → ∀ value, t.pending = some value →
    s.pending = some value ∧ t.live = s.live

theorem retains_step (s : Media) (e : Event) : Retains s (step s e) := by
  cases e with
  | openPeer | close =>
    exact ⟨Nat.le_refl _,fun _ _ => rfl,fun _ _ h => nomatch h⟩
  | wait =>
    exact ⟨Nat.le_refl _,fun _ _ => rfl,fun _ _ h => ⟨h,rfl⟩⟩
  | prepare x =>
    refine ⟨Nat.le_refl _,?_,fun _ _ h => ⟨h,rfl⟩⟩
    intro n le
    simp [step,staged,show n ≠ s.cursor + 1 by omega]
  | commit q cmd =>
    cases h : cas s q cmd with
    | none =>
      simp only [step,h,Option.getD_none]
      exact ⟨Nat.le_refl _,fun _ _ => rfl,fun _ _ got => ⟨got,rfl⟩⟩
    | some t =>
      obtain ⟨_,_,_,_,_,_,rfl,_⟩ := cas_only h
      simp only [step,h,Option.getD_some]
      exact ⟨Nat.le_succ _,fun _ _ => rfl,fun eq => (Nat.succ_ne_self _ eq).elim⟩
  | deliver conn =>
    cases h : drain s conn with
    | none =>
      simp only [step,h,Option.map_none,Option.getD_none]
      exact ⟨Nat.le_refl _,fun _ _ => rfl,fun _ _ got => ⟨got,rfl⟩⟩
    | some pair =>
      obtain ⟨t,raw⟩ := pair
      simp only [step,h,Option.map_some,Option.getD_some]
      simp only [drain,bind,Option.bind_eq_some_iff] at h
      obtain ⟨⟨a,b⟩,_,h⟩ := h
      dsimp only at h
      split at h
      · cases h
        exact ⟨Nat.le_refl _,fun _ _ => rfl,fun _ _ bad => nomatch bad⟩
      · contradiction

theorem durable_prefix {r : Execution} {i j : Nat} (le : i ≤ j) :
    Retains (media r i) (media r j) := by
  induction le with
  | refl => exact ⟨Nat.le_refl _,fun _ _ => rfl,fun _ _ h => ⟨h,rfl⟩⟩
  | @step n le ih =>
    have next : Retains (media r n) (media r (n+1)) := retains_step _ _
    refine ⟨Nat.le_trans ih.grows next.grows,?_,?_⟩
    · exact fun k m => (next.sealed k (Nat.le_trans m ih.grows)).trans (ih.sealed k m)
    · intro same v token
      have mid := Nat.le_antisymm (same ▸ next.grows) ih.grows
      obtain ⟨atN,live⟩ := next.token (same.trans mid.symm) v token
      obtain ⟨atI,prior⟩ := ih.token mid v atN
      exact ⟨atI,live.trans prior⟩

def Installed (r : Execution) (i : Nat) (q : Gate.Request) (cmd : String) : Prop :=
  r.events i = .commit q cmd ∧ cas (media r i) q cmd = some (media r (i+1))

def Released (r : Execution) (i : Nat) (peer out : String) : Prop :=
  r.events i = .deliver peer ∧ drain (media r i) peer = some (media r (i+1),out)

/-- Exact old and new page identifiers, slot and literal payload survive
every later stage. A stale proposal cannot win after any number of steps. -/
theorem durable_choice {r : Execution} {i j q cmd}
    (commit : Installed r i q cmd) (lt : i < j) :
    (media r i).cursor = q.prior.entries.length ∧
    (media r (i+1)).cursor = q.prior.entries.length+1 ∧
    q.prior.entries.length < (media r j).cursor ∧
    ((media r j).row q.prior.entries.length).pin = q.previous ∧
    (media r j).row (q.prior.entries.length+1) = ⟨q.next,q.bytes⟩ ∧
    ∀ q' : Gate.Request, q'.prior.entries.length ≤ q.prior.entries.length →
      ∀ cmd', cas (media r j) q' cmd' = none := by
  have persistent := durable_prefix (r := r) (show i + 1 ≤ j from lt)
  obtain ⟨ready',_,_,_,_,_,chosen,_⟩ := cas_only commit.2
  obtain ⟨_,_,seq,previous,_,bytes⟩ := ready'
  have next : (media r (i+1)).cursor = q.prior.entries.length + 1 := by rw [chosen]; exact congrArg Nat.succ seq
  have grown := persistent.grows
  rw [next] at grown
  refine ⟨seq,next,grown,?_,?_,?_⟩
  · rw [persistent.sealed _ (by omega),chosen,← seq]
    exact previous
  · rw [persistent.sealed _ (by omega),chosen,← seq]
    exact bytes
  · intro q' stale cmd'
    cases later : cas (media r j) q' cmd' with
    | none => rfl
    | some t =>
      have now := (cas_only later).1.2.2.1
      omega

theorem one_installation {r : Execution} {i j q cmd q' cmd'}
    (first : Installed r i q cmd) (second : Installed r j q' cmd')
    (same : q.prior.entries.length = q'.prior.entries.length) :
    i = j ∧ q = q' ∧ cmd = cmd' := by
  rcases Nat.lt_trichotomy i j with before | rfl | later
  · have no := (durable_choice first before).2.2.2.2.2 q' (Nat.le_of_eq same.symm) cmd'
    rw [second.2] at no
    contradiction
  · exact ⟨rfl,Event.commit.inj (first.1.symm.trans second.1)⟩
  · have no := (durable_choice second later).2.2.2.2.2 q (Nat.le_of_eq same) cmd
    rw [first.2] at no
    contradiction

theorem cursor_step {r : Execution} {i : Nat}
    (raised : (media r i).cursor < (media r (i+1)).cursor) :
    ∃ q cmd, Installed r i q cmd ∧ (media r (i+1)).cursor = (media r i).cursor + 1 := by
  rw [media] at raised
  cases ev : r.events i with
  | openPeer | close | prepare | wait =>
    simp [ev,step,connect,crash,staged] at raised
  | deliver conn =>
    cases h : drain (media r i) conn with
    | none => simp [ev,step,h] at raised
    | some pair =>
      obtain ⟨t,raw⟩ := pair
      have out := h
      simp only [drain,bind,Option.bind_eq_some_iff] at out
      obtain ⟨⟨a,b⟩,_,out⟩ := out
      dsimp only at out
      split at out
      · cases out
        simp [ev,step,h] at raised
      · contradiction
  | commit q cmd =>
    cases h : cas (media r i) q cmd with
    | none => simp [ev,step,h] at raised
    | some t =>
      obtain ⟨_,_,_,_,_,_,chosen,_⟩ := cas_only h
      exact ⟨q,cmd,⟨ev,by rw [media,ev,step,h]; rfl⟩,by rw [media,ev,step,h,chosen]; rfl⟩

/-- All occupied slots beyond genesis were installed by actual events.
There are no gaps, even if an arbitrary future row was privately staged. -/
theorem slot_origin {r : Execution} {j n : Nat} (occupied : n < (media r j).cursor) :
    ∃ i q cmd, i < j ∧ Installed r i q cmd ∧ q.prior.entries.length = n ∧
      (media r j).row (n+1) = ⟨q.next,q.bytes⟩ := by
  induction j with
  | zero => exact (Nat.not_lt_zero _ occupied).elim
  | succ j ih =>
    by_cases earlier : n < (media r j).cursor
    · obtain ⟨i,q,cmd,lt,ok,eq,_⟩ := ih earlier
      have after := Nat.lt_succ_of_lt lt
      refine ⟨i,q,cmd,after,ok,eq,?_⟩
      rw [← eq]
      exact (durable_choice ok after).2.2.2.2.1
    obtain ⟨q,cmd,ok,rise⟩ := cursor_step (r := r) (i := j) (by omega)
    have lt := Nat.lt_succ_self j
    have facts := durable_choice ok lt
    have eq : q.prior.entries.length = n := facts.1.symm.trans (by omega)
    exact ⟨j,q,cmd,lt,ok,eq,by rw [← eq]; exact facts.2.2.2.2.1⟩

theorem drain_exact {s t : Media} {conn out : String}
    (sent : drain s conn = some (t,out)) :
    s.pending = some (conn,out) ∧ t = {s with pending := none} := by
  simp only [drain,bind,Option.bind_eq_some_iff] at sent
  obtain ⟨⟨a,b⟩,pending,h⟩ := sent
  dsimp only at h
  split at h
  · rename_i good
    cases h
    rw [← good.1]
    exact ⟨pending,rfl⟩
  · contradiction

/-- Every emitted success, including one separated from the selection
by arbitrary other attempts, is the checked rendering for the current
literal page on the original peer. No assumption of prompt output. -/
theorem release_origin {r : Execution} {j peer out} (sent : Released r j peer out) :
    ∃ i q cmd page reply, i < j ∧ Installed r i q cmd ∧ peer = q.connection ∧
      (media r j).cursor = q.prior.entries.length + 1 ∧ current (media r j) = ⟨q.next,q.bytes⟩ ∧
      (Gate.parsePage q.bytes).toOption = some page ∧ Gate.valid q page = true ∧
      Code.readback cmd = some (.select q.previous (media r j).cursor q.next q.bytes out) ∧
      Delivery.parse out = some reply ∧ Delivery.check (Gate.observed q page) reply = true ∧
      Code.render reply = some out := by
  have mail := (drain_exact sent.2).1
  cases index : (media r j).cursor with
  | zero =>
    have early := (durable_prefix (r := r) (Nat.zero_le j)).token index _ mail
    exact nomatch early.1
  | succ n =>
    obtain ⟨i,q,cmd,lt,ok,len,bytes⟩ := slot_origin (r := r) (j := j) (n := n) (by omega)
    have choice := durable_choice ok lt
    have eq : (media r j).cursor = (media r (i+1)).cursor := by rw [index,choice.2.1,len]
    have token := ((durable_prefix (r := r) (show i + 1 ≤ j from lt)).token eq _ mail).1
    obtain ⟨_,page,raw,parsed,valid,release,chosen,code⟩ := cas_only ok.2
    rw [chosen] at token
    obtain ⟨rfl,rfl⟩ := Prod.mk.inj (Option.some.inj token)
    obtain ⟨reply,_,checked,rendered,got⟩ := Code.release_only release
    rw [choice.1,len] at code
    exact ⟨i,q,cmd,page,reply,lt,ok,rfl,by rw [len],by unfold current; rw [index]; exact bytes,
      parsed,valid,code,got,checked,rendered⟩

/-- Two distinct successes must consume different selected slots.
In particular a lost return cannot be retried after reconnecting. -/
theorem release_once {r : Execution} {i j peer out peer' out'}
    (first : Released r i peer out) (later : Released r j peer' out') (lt : i < j) :
    (media r i).cursor < (media r j).cursor := by
  have saved := durable_prefix (r := r) (show i + 1 ≤ j from lt)
  have old := (drain_exact first.2).2
  have before : (media r (i+1)).cursor = (media r i).cursor := by rw [old]
  rcases Nat.eq_or_lt_of_le saved.grows with same | inc
  · have again := (saved.token same.symm _ (drain_exact later.2).1).1
    rw [old] at again
    contradiction
  · exact before ▸ inc

/-- A successful step on a two-row observation works on the true media
whenever the selected row, the staged row and live state match exactly.
The observer cannot choose any other past or future row on behalf of the
actual selector. -/
theorem local_selection {s view : Media} {q cmd out}
    (cursor : s.cursor = view.cursor) (before : current s = current view)
    (bytes : s.row (s.cursor+1) = view.row (view.cursor+1))
    (live : s.live = view.live) (empty : s.pending = view.pending)
    (ok : cas view q cmd = some (advanced view q.connection out)) :
    cas s q cmd = some (advanced s q.connection out) := by
  obtain ⟨prepared,page,raw,parsed,valid,release,chosen,code⟩ := cas_only ok
  have reply : out = raw :=
    Prod.mk.inj (Option.some.inj (congrArg Media.pending chosen)) |>.2
  subst raw
  have actual : ready s q := by
    obtain ⟨a,b,c,d,e,f⟩ := prepared
    exact ⟨live.trans a,empty.trans b,cursor.trans c,by rw [before]; exact d,
      by rw [before]; exact e,bytes.trans f⟩
  have grant : Gate.grant q =
      some (.select q.previous (view.cursor+1) q.next q.bytes out) := by
    simp [Gate.grant,parsed,valid,release,prepared.2.2.1]
  simp [cas,code,actual,cursor,grant]

/-- Lift a measured one-step record into a contiguous trace. Reading the
same two rows in isolation alone would not establish this connection. -/
theorem run_selection {r : Execution} {i : Nat} {n peer port x y} {q : Gate.Request} {cmd out}
    (old : (media r i).cursor = n ∧ current (media r i) = x)
    (live : (media r i).live = some (peer,port)) (empty : (media r i).pending = none)
    (id : q.connection = peer)
    (stage : r.events i = .prepare y) (commit : r.events (i+1) = .commit q cmd)
    (send : r.events (i+2) = .deliver peer)
    {rows : Nat → Image} (here : rows n = x) (next : rows (n+1) = y)
    (checked : cas ⟨n,rows,some (peer,port),none⟩ q cmd =
      some (advanced ⟨n,rows,some (peer,port),none⟩ peer out)) :
    Installed r (i+1) q cmd ∧ Released r (i+2) peer out ∧
    ((media r (i+3)).cursor = n+1 ∧ current (media r (i+3)) = y) ∧
    (media r (i+3)).live = some (peer,port) ∧ (media r (i+3)).pending = none := by
  have init : media r (i+1) = staged (media r i) y := by rw [media,stage,step]
  have atN : (media r (i+1)).cursor = n := by rw [init]; exact old.1
  have link : (media r (i+1)).live = some (peer,port) := by rw [init]; exact live
  have atNext : (media r (i+1)).row (n+1) = y := by rw [init]; simp [staged,old.1]
  have ok : cas (media r (i+1)) q cmd = some (advanced (media r (i+1)) peer out) := by
    have same := local_selection (s := media r (i+1)) (view := ⟨n,rows,some (peer,port),none⟩)
      (q := q) (out := out) (cmd := cmd) atN
      (by rw [init,stage_private,old.2]; exact here.symm)
      (by rw [atN,atNext]; exact next.symm) link (by rw [init]; exact empty)
      (by rw [id]; exact checked)
    rwa [id] at same
  have chosen : media r (i+2) = advanced (media r (i+1)) peer out := by
    rw [media,commit,step,ok]; rfl
  have got : drain (media r (i+2)) peer = some ({media r (i+2) with pending := none},out) := by
    simp [chosen,drain,advanced,link]
  have sent : media r (i+3) = {media r (i+2) with pending := none} := by
    rw [media,send,step,got]; rfl
  refine ⟨⟨commit,by rw [chosen]; exact ok⟩,⟨send,by rw [sent]; exact got⟩,?_⟩
  rw [sent,chosen]
  exact ⟨⟨congrArg Nat.succ atN,by simp [current,advanced,atN,atNext]⟩,link,rfl⟩

/-- End-to-end statement for the measured owner topology at every time,
including traces which never write, tests and reconnections at the limit. -/
theorem attested {j : Json} (inventory : Owner.Wire.inventory j = true)
    (r : Execution) (i : Nat) :
    (∀ k n p, ¬Topology.Holds (world r.attempts) k n (.guest p)) ∧
    ∃ page, load (current (media r i)) = some page ∧
      page.history.scope = r.first.history.scope ∧
      page.history.entries.length = (media r i).cursor ∧ (media r i).cursor ≤ 1024 ∧
      Chain.check page.history = true ∧ page.history.spent ≤ 100 ∧
      (page.history.tape.map Frame.base).Nodup ∧
      (page.history.objects.map Object.key = r.first.history.scope.setup.keys) := by
  obtain ⟨_,_,cert,forbid⟩ := Owner.Wire.deployed inventory
  have rep := refinement r i
  obtain ⟨page,got,eq⟩ := rep.selected
  have check : Chain.check page.history = true := eq.symm ▸ rep.accepted
  obtain ⟨_,budget,distinct,_⟩ := Chain.end_to_end cert (coverage r.attempts) check
  have limited : (media r i).cursor ≤ 1024 := by
    cases index : (media r i).cursor with
    | zero => omega
    | succ n =>
      obtain ⟨_,q,_,_,ok,len,_⟩ := slot_origin (r := r) (j := i) (n := n) (by omega)
      obtain ⟨_,_,_,_,valid,_⟩ := cas_only ok.2
      have bound := (Gate.authority valid).2.2.2.2.2.2.2.2.2.2.1
      omega
  have scope : ((trace r).disk i).control.head.scope = r.first.history.scope :=
    (extends_to (toRun (trace r)) (Nat.zero_le i)).1
  refine ⟨forbid _,page,got,by rw [eq,scope],by rw [eq,rep.number,rep.linked.1],
    limited,check,budget,distinct,?_⟩
  have order := (fixed_inventory r i).1
  simpa [visible,objects,got] using order

end AgentGuard.L1.Runtime.Owner.Machine
