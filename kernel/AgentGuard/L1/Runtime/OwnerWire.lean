import AgentGuard.L1.Runtime.OwnerGate
import AgentGuard.L1.Runtime.OwnerPublic
import AgentGuard.L1.Runtime.OwnerHandles

/-! The measured IO entry point maps a single private message to one
self-checked instruction. An invalid or ambiguous input yields null. -/
namespace AgentGuard.L1.Runtime.Owner.Wire
open Mediation Mediation.Gateway Host Workspace

def same (a b : Layout) : Bool :=
  decide (a.roots = b.roots ∧ a.transfers = b.transfers ∧ a.trusted = b.trusted)

theorem same_iff (a b) : same a b = true ↔ a = b := by
  cases a; cases b; simp [same]

def fits (p : Topology.Plan) : Bool :=
  [Power.files,.network,.git,.control,.inherited,.process,.anchor].all fun k => same (p k) (layout k)

theorem all_resources {p} (ok : fits p = true) : p = layout := by
  funext k
  exact (same_iff _ _).mp (List.all_eq_true.mp ok k (by cases k <;> decide))

def inventory (j : Json) : Bool :=
  match (Attestation.parse j).toOption with
  | some (expected,seen,p) => Attestation.check expected seen p && fits p
  | none => false

theorem deployed {j} (ok : inventory j = true) :
    ∃ pins, (Attestation.parse j).toOption = some (pins,pins,layout) ∧
      Attestation.check pins pins layout = true ∧
      ∀ a k n i, ¬Topology.Holds (world a) k n (.guest i) := by
  unfold inventory at ok
  split at ok
  · rename_i x y p got
    obtain ⟨cert,equal⟩ := Bool.and_eq_true_iff.mp ok
    obtain rfl := all_resources equal
    have eq := (of_decide_eq_true (Bool.and_eq_true_iff.mp
      (Bool.and_eq_true_iff.mp cert).1).1).1
    subst y
    exact ⟨x,got,cert,no_raw⟩
  · contradiction

structure Job where
  context : Mount.Context
  ticket : ProjectRun.Challenge
  cases : List Trial.Case
  signed : String
  spec : String
  deriving DecidableEq, Repr

def parseJob (j : Json) : Except String Job := do
  match (← j.getArr?).toList with
  | [ctx,.str ticket,.str spec] =>
    return ⟨← Mount.parseContext ctx,← Mount.challenge (← Text.parse ticket),
      ← Trial.casesOf spec,ticket,spec⟩
  | _ => throw "invalid challenge"

def boundJob (q : Job) : Prop :=
  q.ticket.session = q.context.setup.epoch ∧ q.ticket.policy = Installation.policy ∧
  q.ticket.objects = q.context.actual ∧ q.ticket.total = q.cases.length ∧
  0 < q.cases.length ∧ q.cases.length ≤ 64 ∧
  Attestation.validDigest q.ticket.runId = true ∧ Attestation.validDigest q.ticket.build = true ∧
  q.ticket.suite = q.spec ∧ (Trial.casesOf q.spec).toOption = some q.cases ∧
  Attestation.validDigest q.ticket.toolchain = true ∧
  Attestation.validDigest q.ticket.dependencies = true

instance (q) : Decidable (boundJob q) := by unfold boundJob; infer_instance

def run (q : Job) : Option Code.Instruction :=
  if Mount.permitTest q.context && decide (boundJob q) then some (.run q.signed q.spec) else none

theorem permits {q c} (ok : run q = some c) :
    c = .run q.signed q.spec ∧ Mount.permitTest q.context = true ∧ boundJob q := by
  unfold run at ok
  split at ok
  · rename_i h
    obtain ⟨permit,test⟩ := Bool.and_eq_true_iff.mp h
    exact ⟨(Option.some.inj ok).symm,permit,of_decide_eq_true test⟩
  · contradiction

theorem exact_challenge {q c} (ok : run q = some c) :
    c = .run q.signed q.spec ∧ q.ticket.suite = q.spec ∧
    (Trial.casesOf q.ticket.suite).toOption = some q.cases ∧
    q.ticket.objects = q.context.actual := by
  obtain ⟨cmd,_,_,_,objects,_,_,_,_,_,spec,same,_⟩ := permits ok
  exact ⟨cmd,spec,by rw [spec,same],objects⟩

def publication (q : Chain.Release) (raw : String) : Option Code.Instruction := do
  let c ← ((Text.parse raw).bind Publication.parseCandidate).toOption
  if Chain.authorize q && decide (q.measured = c) then some (.publish raw) else none

theorem local_only {q raw cmd} (ok : publication q raw = some cmd) :
    cmd = .publish raw ∧ Chain.authorize q = true ∧ q.approved = q.measured ∧
    ((Text.parse raw).bind Publication.parseCandidate).toOption = some q.approved ∧
    q.approved.ref = "refs/heads/main" ∧ q.used = false ∧ q.now < q.approved.expiry := by
  simp only [publication,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨c,got,h⟩ := ok
  split at h
  · rename_i test
    obtain ⟨good,same'⟩ := Bool.and_eq_true_iff.mp test
    obtain rfl := of_decide_eq_true same'
    obtain ⟨_,_,_,_,_,_,_,_,_,valid,_⟩ := Chain.publication_provenance good
    obtain ⟨agree,_,ref,_,_,_,used,_,expiry,_⟩ := Publication.exact_candidate valid
    exact ⟨(Option.some.inj h).symm,good,agree,by rw [show q.approved = q.measured from agree]; exact got,
      ref,used,expiry⟩
  · contradiction

inductive Request where
  | selection (q : Gate.Request)
  | refusal (id revision : Nat)
  | testing (q : Job)
  | publishing (q : Chain.Release) (bytes : String)
  | announcement (q : Public.Input)
  deriving DecidableEq, Repr

def parse (raw : String) : Option Request := do
  let items ← (← (Text.parse raw).toOption).getArr?.toOption
  match items.toList with
  | [.str "announce",j] => return .announcement (← (Public.parse j).toOption)
  | [.str "select",j] => return .selection (← (Gate.parse j).toOption)
  | [.str "deny",i,n] => return .refusal (← i.getNat?.toOption) (← n.getNat?.toOption)
  | [.str "run",j] => return .testing (← (parseJob j).toOption)
  | [.str "publish",q,.str c] => return .publishing (← (Chain.parseRelease q).toOption) c
  | _ => none

def dispatch : Request → Option Code.Instruction
  | .announcement q => Public.issue q
  | .selection q => Gate.grant q
  | .refusal i n => Code.deny i n
  | .testing q => run q
  | .publishing q c => publication q c

def evaluate (line : String) : String :=
  ((parse line >>= dispatch) >>= Code.emit).getD "null"

theorem fail_closed {line} (bad : (parse line >>= dispatch) = none) :
    evaluate line = "null" := by rw [evaluate,bad]; rfl

theorem routed {line} (ok : evaluate line ≠ "null") :
    ∃ q cmd, parse line = some q ∧ dispatch q = some cmd ∧
      Code.emit cmd = some (evaluate line) ∧ Code.readback (evaluate line) = some cmd := by
  unfold evaluate at *
  cases h : ((parse line >>= dispatch) >>= Code.emit) with
  | none => rw [h] at ok; exact (ok rfl).elim
  | some raw =>
    obtain ⟨cmd,sent,w⟩ := Option.bind_eq_some_iff.mp h
    obtain ⟨q,parsed,out⟩ := Option.bind_eq_some_iff.mp sent
    exact ⟨q,cmd,parsed,out,w,(Code.roundtrip w).2⟩

theorem only_selected {line q} (p : parse line = some (.selection q))
    (ok : evaluate line ≠ "null") :
    ∃ page raw, (Gate.parsePage q.bytes).toOption = some page ∧ Gate.valid q page = true ∧
      Code.release (Gate.observed q page) = some raw ∧
      Code.readback (evaluate line) = some (.select q.previous (q.prior.entries.length+1) q.next q.bytes raw) := by
  obtain ⟨_,cmd,found,pass,_,actual⟩ := routed ok
  cases Option.some.inj (found.symm.trans p)
  obtain ⟨page,raw,seen,v,r,rfl⟩ := Gate.granted pass
  exact ⟨page,raw,seen,v,r,actual⟩

end AgentGuard.L1.Runtime.Owner.Wire
