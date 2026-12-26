import AgentGuard.L1.Runtime.OwnerCode

/-! A sealed page has a single parent. The exact string and the exact
client bytes are checked together. The candidate generator is unrestricted. -/
namespace AgentGuard.L1.Runtime.Owner.Gate
open Mediation Mediation.Gateway Host Workspace

structure Page where
  previous : String
  connection : String
  history : Chain.History
  evidence : Option Trial.RunData
  deriving DecidableEq, Repr

def parsePage (raw : String) : Except String Page := do
  match (← (← Text.parse raw).getArr?).toList with
  | [.str p,.str id,h,e] => return ⟨p,id,← Chain.parse h,← Trial.parseData e⟩
  | _ => throw "invalid page"

structure Request where
  prior : Chain.History
  port : Nat
  connection : String
  wire : String
  offer : Offer
  previous : String
  next : String
  bytes : String
  suite : List Trial.Case
  runId : String
  deriving DecidableEq, Repr

def parseOffer (j : Json) : Except String Offer := do
  match (← j.getArr?).toList with
  | [.str epoch,i,.str raw,frames,after,n,.bool stop] =>
    return ⟨epoch,← i.getNat?,raw,← Mount.chunk frames,← Mount.objects after,← n.getNat?,stop⟩
  | _ => throw "invalid proposal"

def parse (j : Json) : Except String Request := do
  match (← j.getArr?).toList with
  | [h,p,.str conn,.str raw,o,.str prev,.str next,.str bytes,.str cs,.str id] =>
    let prior ← Chain.parse h
    if cs ≠ prior.scope.suite then throw "changed suite"
    return ⟨prior,← p.getNat?,conn,raw,← parseOffer o,prev,next,bytes,← Trial.casesOf cs,id⟩
  | _ => throw "invalid selection"

def state (q : Request) : State := ⟨q.prior,some q.port⟩

def report (q : Request) (page : Page) : Option Chain.Report :=
  page.evidence.map fun _ => Trial.result q.prior q.runId

def authentic (q : Request) (page : Page) : Bool :=
  match Mount.packet q.wire, page.evidence with
  | some ⟨_,_,.test⟩, some r => Trial.check q.prior q.suite q.runId r
  | some ⟨_,_,.test⟩, none => false
  | some _, none => q.runId == ""
  | _, _ => false

def issued (q : Request) (page : Page) := entry q.prior q.port q.offer (report q page)

def observed (q : Request) (page : Page) : Pointer.Observation :=
  let e := issued q page
  let ctx : Mount.Context := ⟨q.prior.scope.setup,q.prior.tape,q.port,e.minimum,q.wire,
    q.prior.objects,e.receipt.map (Chain.evidence q.prior.scope q.prior.objects)⟩
  ⟨ctx,q.previous,page.previous,q.offer.suffix,page.history.objects⟩

def within (q : Request) (page : Page) : Prop :=
  page.previous = q.previous ∧ page.connection = q.connection ∧ q.wire = q.offer.raw ∧
  page.history = candidate q.prior q.port q.offer (report q page) ∧
  q.previous ≠ q.next ∧ q.prior.entries.length < 1024 ∧ page.history.tape.length ≤ 1024 ∧
  q.offer.suffix.length ≤ 64 ∧ q.port ≤ q.prior.tape.length ∧
  q.suite.length = q.prior.scope.cases ∧ q.suite.length ≤ 64 ∧ 0 < q.suite.length ∧
  (Trial.casesOf q.prior.scope.suite).toOption = some q.suite

instance (q page) : Decidable (within q page) := by unfold within; infer_instance

def valid (q : Request) (page : Page) : Bool :=
  Chain.check q.prior && Attestation.validDigest q.connection &&
    Attestation.validDigest q.next && authentic q page &&
    allow (state q) q.port q.offer (report q page) && decide (within q page)

def grant (q : Request) : Option Code.Instruction := do
  let page ← (parsePage q.bytes).toOption
  if valid q page then
    let out ← Code.release (observed q page)
    return .select q.previous (q.prior.entries.length+1) q.next q.bytes out
  else none

theorem granted {q cmd} (ok : grant q = some cmd) :
    ∃ page raw, (parsePage q.bytes).toOption = some page ∧
      valid q page = true ∧ Code.release (observed q page) = some raw ∧
      cmd = .select q.previous (q.prior.entries.length+1) q.next q.bytes raw := by
  simp only [grant,bind,Option.bind_eq_some_iff,pure] at ok
  obtain ⟨page,got,h⟩ := ok
  split at h
  · simp only [Option.bind_eq_some_iff,Option.some.injEq] at h
    obtain ⟨raw,e,rfl⟩ := h
    exact ⟨page,raw,got,by assumption,e,rfl⟩
  · contradiction

theorem authority {q page} (ok : valid q page = true) :
    Chain.check q.prior = true ∧ Attestation.validDigest q.connection = true ∧
    Attestation.validDigest q.next = true ∧ authentic q page = true ∧
    allow (state q) q.port q.offer (report q page) = true ∧ within q page := by
  simpa only [valid,Bool.and_eq_true,decide_eq_true_eq,and_assoc] using ok

theorem exact_step {q page} (ok : valid q page = true) :
    page.history.entries = q.prior.entries ++ [issued q page] ∧
    (issued q page).raw = q.wire ∧ page.history.objects = q.offer.objects ∧
    Chain.check page.history = true ∧
    ∃ s t, Chain.run q.prior.scope q.prior.entries = some s ∧
      Chain.step q.prior.scope s (issued q page) = some t ∧
      Chain.run page.history.scope page.history.entries = some t := by
  obtain ⟨_,_,_,_,yes,_,_,raw,eq,_⟩ := authority ok
  have good : Chain.check page.history = true := by
    rw [eq]
    exact (Bool.and_eq_true_iff.mp yes).2
  obtain ⟨t,_,path,_⟩ := Chain.checked good
  refine ⟨by rw [eq]; rfl,raw.symm,by rw [eq]; rfl,good,?_⟩
  have full := path
  rw [eq] at full
  change Chain.run q.prior.scope (q.prior.entries ++ issued q page :: []) = _ at full
  obtain ⟨s,u,pre,go,endp⟩ := Chain.cut full
  obtain rfl : u = t := Option.some.inj endp
  exact ⟨s,u,pre,go,path⟩

theorem authentic_test {q page p} (ok : valid q page = true)
    (got : Mount.packet q.wire = some p) (isTest : p.action = .test) :
    ∃ data, page.evidence = some data ∧ Trial.check q.prior q.suite q.runId data = true ∧
      (issued q page).receipt = some (Trial.result q.prior q.runId) := by
  obtain ⟨_,_,_,a,_,_,_,raw,_⟩ := authority ok
  cases p with
  | mk i n act =>
    change act = _ at isTest
    subst act
    cases e : page.evidence with
    | none => simp [authentic,got,e] at a
    | some data =>
      refine ⟨data,rfl,by simpa [authentic,got,e] using a,?_⟩
      simp [issued,entry,← raw,got,report,e]

theorem no_relabel {q cmd} (ok : grant q = some cmd) :
    q.wire = q.offer.raw ∧ ∃ page raw, (parsePage q.bytes).toOption = some page ∧
      page.connection = q.connection ∧ page.previous = q.previous ∧
      page.history.objects = q.offer.objects ∧
      cmd = .select q.previous (q.prior.entries.length+1) q.next q.bytes raw ∧
      ∃ r, Delivery.parse raw = some r ∧ Delivery.check (observed q page) r = true := by
  obtain ⟨page,raw,seen,v,sent,act⟩ := granted ok
  obtain ⟨_,_,_,_,_,prev,id,wire,_⟩ := authority v
  obtain ⟨r,_,checked,_,parsed⟩ := Code.release_only sent
  exact ⟨wire,page,raw,seen,id,prev,(exact_step v).2.2.1,act,r,parsed,checked⟩

end AgentGuard.L1.Runtime.Owner.Gate
