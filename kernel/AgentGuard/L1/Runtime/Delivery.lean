import AgentGuard.L1.Runtime.Chain

/-! The operator checks the *outgoing* managed packet separately from
the grant. A typed projection omits every private field, including the
anchor, raw test output and approval. The host transmits only a checked
reply after its pointer swap has been durably witnessed. -/
namespace AgentGuard.L1.Runtime.Delivery
open Mediation Mediation.Gateway Host Workspace

inductive Payload where
  | empty
  | file (key : String) (version : Nat) (text : Option String)
  | tests (executed : Nat)
  deriving DecidableEq, Repr

structure Reply where
  id : Nat
  ok : Bool
  revision : Nat
  stopped : Bool
  result : Payload
  deriving DecidableEq, Repr

def payload (j : Json) : Except String Payload := do
  match j with
  | .null => return .empty
  | .obj fields =>
    if fields.length = 1 then
      Mount.exactFields j ["executed"]
      return .tests (← Mount.nat j "executed")
    Mount.exactFields j ["key","version","text"]
    let text ← match ← j.getObjVal? "text" with
      | .null => pure none
      | .str text => pure (some text)
      | _ => throw "invalid file text"
    return .file (← Mount.str j "key") (← Mount.nat j "version") text
  | _ => throw "invalid result"

def decode (j : Json) : Except String Reply := do
  Mount.exactFields j ["id","ok","revision","stopped","result"]
  return ⟨← Mount.nat j "id",← (← j.getObjVal? "ok").getBool?,← Mount.nat j "revision",
    ← (← j.getObjVal? "stopped").getBool?,← payload (← j.getObjVal? "result")⟩

def parse (raw : String) : Option Reply :=
  ((Text.parse raw).bind decode).toOption

def reflects (x : Mount.Context) : Mount.Op → Payload → Bool
  | .read k, .file name v data =>
    decide (k = name ∧ data ≠ some vacant ∧ (⟨k,v,data.getD vacant⟩ : Object) ∈ x.actual)
  | .test, .tests n =>
    match x.evidence with
    | some (t,_) => decide (n = t.total)
    | none => false
  | .changes _, .empty | .stop, .empty => true
  | _, _ => false

def matchesPacket (x : Mount.Context) (size : Nat) (r : Reply) : Bool :=
  match Mount.packet x.raw with
  | some a =>
    decide (r.id = a.id ∧ r.ok = true ∧ r.revision = x.tape.length + size ∧
      r.stopped = decide (a.action = .stop)) && reflects x a.action r.result
  | none => false

def check (o : Pointer.Observation) (r : Reply) : Bool :=
  Pointer.confirm o && matchesPacket o.context o.suffix.length r

def delivery (j : Json) : Option (Pointer.Observation × Reply) := do
  let [obs,.str raw] := (← j.getArr?.toOption).toList | none
  return (← (Pointer.parse obs).toOption,← parse raw)

def accept (j : Json) : Bool :=
  match delivery j with
  | some (o,r) => check o r
  | none => false

def denied (id revision : Nat) : Reply := ⟨id,false,revision,false,.empty⟩

def refusal (j : Json) : Bool :=
  match j with
  | .arr #[id,rev,.str raw] =>
    match id.getNat?, rev.getNat? with
    | .ok i, .ok n => decide (parse raw = some (denied i n))
    | _, _ => false
  | _ => false

theorem denial_empty {i n : Nat} {raw : String}
    (ok : refusal (.arr #[toJson i,toJson n,.str raw]) = true) :
    parse raw = some ⟨i,false,n,false,.empty⟩ := by
  change decide (parse raw = some (denied i n)) = true at ok
  exact of_decide_eq_true ok

theorem bound {o r} (ok : check o r = true) :
    o.current = o.expected ∧
    ∃ a ans, Mount.packet o.context.raw = some a ∧ Mount.compute o.context = some ans ∧
      o.suffix = ans.frames ∧ o.objects = ans.objects ∧
      r.id = a.id ∧ r.ok = true ∧ r.revision = o.context.tape.length + o.suffix.length ∧
      r.stopped = decide (a.action = .stop) ∧ reflects o.context a.action r.result = true := by
  obtain ⟨proof,reply⟩ := Bool.and_eq_true_iff.mp ok
  obtain ⟨head,ans,good,frames,after⟩ := Pointer.confirmed proof
  unfold matchesPacket at reply
  split at reply
  · rename_i a parsed
    obtain ⟨fields,view⟩ := Bool.and_eq_true_iff.mp reply
    obtain ⟨id,yes,rev,stop⟩ := of_decide_eq_true fields
    exact ⟨head,a,ans,parsed,good,frames,after,id,yes,rev,stop,view⟩
  · contradiction

/-- Only a matching read grant can reveal any file, and then only that
slot's current version and exact content. Vacancy is represented by null. -/
theorem file_only {o r k n data} (ok : check o r = true) (sent : r.result = .file k n data) :
    ∃ a s, Mount.packet o.context.raw = some a ∧ a.action = .read k ∧
      replay o.context.setup o.context.tape = some s ∧ k ∈ o.context.setup.keys ∧
      n = (s.gate.items.files k).version ∧ data = material (s.gate.items.files k) ∧
      o.suffix = [⟨o.context.setup.epoch,s.serial,o.context.port,.guest (.read k)⟩] := by
  obtain ⟨_,a,ans,raw,go,frames,_,_,_,_,_,view⟩ := bound ok
  obtain ⟨p,s,ops,t,parsed,path,h,actions,_,suffix,_⟩ := Mount.computed go
  obtain rfl := Option.some.inj (raw.symm.trans parsed)
  rw [sent] at view
  cases act : a.action <;> simp only [act,reflects] at view <;> try contradiction
  rename_i key
  obtain ⟨rfl,present,mem⟩ := of_decide_eq_true view
  rw [h.1.2.2.2.1] at mem
  obtain ⟨j,inside,cell⟩ := List.mem_map.mp mem
  obtain rfl : j = key := congrArg Object.key cell
  have ver := congrArg Object.version cell
  have text := congrArg Object.text cell
  simp only [objectAt] at ver text
  simp only [act,Mount.actions,Option.some.injEq] at actions
  refine ⟨a,s,raw,act,path,inside,ver.symm,?_,by rw [frames,suffix,← actions]; rfl⟩
  cases data <;> simp [material,text] at present ⊢
  assumption

theorem tests_only {o r n} (ok : check o r = true) (sent : r.result = .tests n) :
    ∃ a ticket report, Mount.packet o.context.raw = some a ∧ a.action = .test ∧
      o.context.evidence = some (ticket,report) ∧
      ProjectRun.valid o.context.setup.epoch o.context.actual ticket report = true ∧
      report.indices = List.range n ∧ n > 0 ∧ n ≤ 64 ∧ report.status = 0 := by
  obtain ⟨_,a,ans,raw,go,_,_,_,_,_,_,view⟩ := bound ok
  rw [sent] at view
  cases act : a.action <;> simp only [act,reflects] at view <;> try contradiction
  obtain ⟨_,t,w,ev,valid,_,_,exit⟩ := Mount.test_or_stop go raw (.inl act)
  simp [ev] at view
  obtain ⟨lo,hi,_,_,_,_,_,_,_,_,_,_,indices⟩ := ProjectRun.bound valid
  rw [view]
  exact ⟨a,t,w,raw,act,ev,valid,indices,lo,hi,exit⟩

theorem no_extra_data {o r a} (ok : check o r = true)
    (raw : Mount.packet o.context.raw = some a)
    (silent : a.action = .stop ∨ ∃ xs, a.action = .changes xs) : r.result = .empty := by
  obtain ⟨_,p,_,parsed,_,_,_,_,_,_,_,view⟩ := bound ok
  obtain rfl := Option.some.inj (raw.symm.trans parsed)
  rcases silent with stop | ⟨xs,changes⟩ <;> cases result : r.result <;>
    simp_all only [reflects,Bool.false_eq_true] <;> rfl

/-- An unrelated slot, altered bytes, or added evidence cannot form a
second accepted reply for the same observation. This is uniqueness of
the decoded public value, independent of JSON whitespace. -/
theorem unique {o r q} (first : check o r = true) (next : check o q = true) : r = q := by
  obtain ⟨_,a,_,raw,_,_,_,id,success,rev,h,view⟩ := bound first
  obtain ⟨_,b,_,other,_,_,_,id',success',rev',h',view'⟩ := bound next
  obtain rfl := Option.some.inj (raw.symm.trans other)
  have payloadEq : r.result = q.result := by
    cases act : a.action with
    | read k =>
      cases x : r.result <;> simp only [x,act,reflects] at view <;> try contradiction
      cases y : q.result <;> simp only [y,act,reflects] at view' <;> try contradiction
      obtain ⟨rfl,_⟩ := of_decide_eq_true view
      obtain ⟨rfl,_⟩ := of_decide_eq_true view'
      obtain ⟨_,s,_,_,path,_,n,text,_⟩ := file_only first x
      obtain ⟨_,t,_,_,path',_,n',text',_⟩ := file_only next y
      obtain rfl := Option.some.inj (path.symm.trans path')
      rw [n,text,n',text']
    | test =>
      cases x : r.result <;> simp only [x,act,reflects] at view <;> try contradiction
      cases y : q.result <;> simp only [y,act,reflects] at view' <;> try contradiction
      split at view <;> simp_all
    | changes xs =>
      exact (no_extra_data first raw (.inr ⟨xs,act⟩)).trans
        (no_extra_data next raw (.inr ⟨xs,act⟩)).symm
    | stop =>
      exact (no_extra_data first raw (.inl act)).trans (no_extra_data next raw (.inl act)).symm
  cases r
  cases q
  simp_all

/-- Offline counterpart of the send guard. Consume *exactly* one public
reply per accepted packet. Recompute the size of each batch from the
earlier history. Host refusals have no grant and are checked separately. -/
def follow (b : Chain.Scope) (s : Chain.State) : List Chain.Entry → List String → Bool
  | [], [] => true
  | e :: es, raw :: rs =>
    match Chain.step b s e, parse raw with
    | some t, some r =>
      matchesPacket (Chain.context b s e) (t.tape.length - s.tape.length) r && follow b t es rs
    | _, _ => false
  | _, _ => false

def responses (h : Chain.History) (rs : List String) : Bool :=
  follow h.scope (Chain.initial h.scope) h.entries rs

theorem lengths {b s es rs} (ok : follow b s es rs = true) : es.length = rs.length := by
  induction es generalizing s rs with
  | nil => cases rs <;> simp_all [follow]
  | cons e es ih =>
    cases rs with
    | nil => contradiction
    | cons raw rs =>
      rw [follow] at ok
      split at ok
      · exact congrArg Nat.succ (ih (Bool.and_eq_true_iff.mp ok).2)
      · contradiction

/-- At every cut of an accepted transcript a particular original packet,
its exact resulting kernel frames and the corresponding decoded response
are tied together. No supplied offset or batch length is trusted. -/
theorem every_reply {h xs e ys rs} (ok : responses h rs = true)
    (cut : h.entries = xs ++ e :: ys) :
    ∃ s t p raw q r ans, Chain.run h.scope xs = some s ∧ Chain.step h.scope s e = some t ∧
      rs = p ++ raw :: q ∧ p.length = xs.length ∧ parse raw = some r ∧
      Mount.compute (Chain.context h.scope s e) = some ans ∧ t.tape = s.tape ++ ans.frames ∧
      matchesPacket (Chain.context h.scope s e) ans.frames.length r = true := by
  unfold responses at ok
  rw [cut] at ok
  unfold Chain.run
  clear cut
  generalize Chain.initial h.scope = start at ok ⊢
  induction xs generalizing start rs with
  | nil =>
    cases rs with
    | nil => contradiction
    | cons raw rs =>
      simp only [List.nil_append,follow] at ok
      split at ok
      · rename_i t r step parsed
        obtain ⟨a,ans,_,_,computed,eq⟩ := Chain.accepted step
        have frames : t.tape = start.tape ++ ans.frames := by rw [eq]; rfl
        refine ⟨start,t,[],raw,rs,r,ans,rfl,step,rfl,rfl,parsed,computed,frames,?_⟩
        simpa [frames] using (Bool.and_eq_true_iff.mp ok).1
      · contradiction
  | cons x xs ih =>
    cases rs with
    | nil => contradiction
    | cons raw rs =>
      simp only [List.cons_append,follow] at ok
      split at ok
      · rename_i t r step _
        obtain ⟨s,u,p,v,q,w,ans,pre,next,eq,n,parsed,computed,frames,match'⟩ :=
          ih t (Bool.and_eq_true_iff.mp ok).2
        refine ⟨s,u,raw::p,v,q,w,ans,?_,next,by rw [eq]; rfl,by simp [n],parsed,computed,frames,match'⟩
        simp [List.foldlM_cons,step,pre]
      · contradiction

end AgentGuard.L1.Runtime.Delivery
