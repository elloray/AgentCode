import AgentGuard.L1.Runtime.OwnerDurability
import AgentGuard.L1.External.Leaf

/-! The two validators receive the same frozen transaction and actual selected
row from a small actuator. A faulty lane may return anything, including a
forged pass or an old stamp. At least one verdict for this very transaction
must be produced by the reference semantics. The actuator alone owns the
append and output primitive. It neither parses the project language nor runs
the external tests. These are explicit contracts, not claims about macOS. -/
namespace AgentGuard.L1.Runtime.External
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine
open A64

deriving instance DecidableEq for Gate.Request

/-- Owned by the external selector, never deserialised from a proposal.
The handle names an immutable transaction. It is not a truncated digest. -/
structure Capture where
  domain : String
  generation : Word
  handle : Word
  packet : String
  result : Option Trial.RunData
  active : Bool
  deriving DecidableEq

/-- Arbitrary data. Even the suggested proof, action and reply can be wrong. -/
structure Bid where
  domain : String
  generation : Word
  sequence : Word
  handle : Word
  request : Gate.Request
  command : String
  reply : String
  deriving DecidableEq

/-- A direct reference to the same frozen record at both checkers.
Structural equality includes all strings and the two literal images. -/
structure Stamp where
  capture : Capture
  cursor : Nat
  old : Image
  prepared : Image
  connection : Option (String × Nat)
  pending : Option (String × String)
  bid : Bid
  deriving DecidableEq

def stamp (s : Media) (c : Capture) (b : Bid) : Stamp :=
  ⟨c,s.cursor,current s,s.row (s.cursor+1),s.live,s.pending,b⟩

def check (s : Media) (c : Capture) (b : Bid) : Option Stamp := do
  guard (c.domain = b.domain ∧ c.packet = b.request.wire)
  let page ← (Gate.parsePage b.request.bytes).toOption
  guard (page.evidence = c.result)
  let t ← cas s b.request b.command
  guard (t.pending = some (b.request.connection,b.reply))
  return stamp s c b

theorem checked {s c b} (ok : check s c b = some (stamp s c b)) :
    c.domain = b.domain ∧ c.packet = b.request.wire ∧
    (∃ page, (Gate.parsePage b.request.bytes).toOption = some page ∧
      page.evidence = c.result ∧ Gate.valid b.request page = true) ∧
    cas s b.request b.command = some (advanced s b.request.connection b.reply) := by
  simp only [check,bind,Option.bind_eq_some_iff,guard,pure] at ok
  obtain ⟨_,h,p,parsed,_,bound,t,accepted,_,reply,_⟩ := ok
  split at h <;> try contradiction
  split at bound <;> try contradiction
  split at reply <;> try contradiction
  obtain ⟨_,p',out,parsed',valid,_,eq,_⟩ := cas_only accepted
  have same := Option.some.inj (parsed.symm.trans parsed')
  subst p'
  subst t
  have label : (advanced s b.request.connection out).pending =
      some (b.request.connection,b.reply) := by assumption
  have id : out = b.reply := (Prod.mk.inj (Option.some.inj label)).2
  subst out
  exact ⟨(by assumption : c.domain = b.domain ∧ c.packet = b.request.wire).1,
         (by assumption : c.domain = b.domain ∧ c.packet = b.request.wire).2,
         ⟨p,parsed,by assumption,valid⟩,accepted⟩

/-- One compromised lane, including any code generator and its runtime.
A faulty lane can always withhold its approval. -/
inductive Fault where
  | none
  | left (arbitrary : Option Stamp)
  | right (arbitrary : Option Stamp)

def pair (ref : Option Stamp) : Fault → Option Stamp × Option Stamp
  | .none => (ref,ref)
  | .left z => (z,ref)
  | .right z => (ref,z)

def mask (a b c : Bool) : Word :=
  (if a then 1 else 0) ||| (if b then 2 else 0) ||| (if c then 4 else 0)

theorem mask_exact (a b c : Bool) : (7 : Word) = mask a b c ↔
    a = true ∧ b = true ∧ c = true := by cases a <;> cases b <;> cases c <;> decide +kernel

abbrev Pair := Option Stamp × Option Stamp

def regs (s : Media) (c : Capture) (b : Bid) (v : Pair) : Regs
  | 0 => c.generation
  | 1 => b.generation
  | 2 => BitVec.ofNat 64 s.cursor
  | 3 => b.sequence
  | 4 => c.handle
  | 5 => b.handle
  | 6 => 7
  | 7 => mask (decide (v.1 = some (stamp s c b))) (decide (v.2 = some (stamp s c b)))
        (c.active && decide (s.cursor < 2^64))
  | _ => 0

def actuator (s : Media) (c : Capture) (b : Bid) (v : Pair) : Bool :=
  match A64.run bytes (regs s c b v) with
  | some r => decide (r.regs 0 = 0)
  | none => false

def wins (s : Media) (c : Capture) (b : Bid) (f : Fault) :=
  actuator s c b (pair (check s c b) f)

theorem handshake {s c b v} : actuator s c b v = true ↔
    c.generation = b.generation ∧ BitVec.ofNat 64 s.cursor = b.sequence ∧
    c.handle = b.handle ∧ v.1 = some (stamp s c b) ∧ v.2 = some (stamp s c b) ∧
    c.active = true ∧ s.cursor < 2^64 := by
  have h : actuator s c b v = true ↔ A64.accept bytes (regs s c b v) := by
    unfold actuator A64.accept
    rw [executes]
    simp
  rw [h,A64.exact]
  simp only [regs,mask_exact,decide_eq_true_eq,Bool.and_eq_true]

theorem fresh {s c b f} (ok : wins s c b f = true) :
    c.generation = b.generation ∧ s.cursor = b.sequence.toNat ∧ c.handle = b.handle ∧
    c.active = true ∧ check s c b = some (stamp s c b) := by
  obtain ⟨a,n,h,l,r,t,u⟩ := handshake.mp ok
  have seq := congrArg BitVec.toNat n
  rw [BitVec.toNat_ofNat,Nat.mod_eq_of_lt u] at seq
  refine ⟨a,seq,h,t,?_⟩
  cases f with
  | none => exact l
  | left _ => exact r
  | right _ => exact l

theorem sound {s c b f} (ok : wins s c b f = true) :
    cas s b.request b.command = some (advanced s b.request.connection b.reply) :=
  (checked (fresh ok).2.2.2.2).2.2.2

theorem possible {s c b} (a : c.generation = b.generation)
    (n : BitVec.ofNat 64 s.cursor = b.sequence) (h : c.handle = b.handle)
    (active : c.active = true) (small : s.cursor < 2^64)
    (ok : check s c b = some (stamp s c b)) : wins s c b .none = true :=
  handshake.mpr ⟨a,n,h,ok,ok,active,small⟩

theorem missing (s c b) : wins s c b (.left none) = false ∧
    wins s c b (.right none) = false := by
  simp [wins,handshake,pair,Bool.eq_false_iff]

theorem stale {s c b} (n : s.cursor ≠ b.sequence.toNat) (f : Fault) :
    wins s c b f = false := by
  exact Bool.eq_false_iff.mpr (fun bad => n (fresh bad).2.1)

theorem no_rebind {s c b x} (ok : actuator s c b x = true)
    {s' c' b' y} (ok' : actuator s' c' b' y = true) (same : x.1 = y.1) :
    c = c' ∧ b = b' ∧ s.cursor = s'.cursor ∧ current s = current s' ∧
    s.row (s.cursor+1) = s'.row (s'.cursor+1) := by
  rw [(handshake.mp ok).2.2.2.1,(handshake.mp ok').2.2.2.1] at same
  obtain ⟨a,n,p,q,_,_,bid⟩ := Stamp.mk.inj (Option.some.inj same)
  exact ⟨a,bid,n,p,q⟩

/-- A counterexample if BOTH endorsement sources and their authentication
are lost. There is no independent semantic verifier inside the actuator. -/
theorem two_corrupt {s c b} (a : c.generation = b.generation)
    (n : BitVec.ofNat 64 s.cursor = b.sequence) (h : c.handle = b.handle)
    (active : c.active = true) (small : s.cursor < 2^64)
    (wrong : c.packet ≠ b.request.wire) :
    check s c b = none ∧
    actuator s c b (some (stamp s c b),some (stamp s c b)) = true := by
  refine ⟨?_,handshake.mpr ⟨a,n,h,rfl,rfl,active,small⟩⟩
  simp [check,guard,wrong]

end AgentGuard.L1.Runtime.External
