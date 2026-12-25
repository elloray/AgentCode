import AgentGuard.L1.Glob

/-!
Denotational policy semantics, with newest-first histories. The propositions
below do not mention the executable judges, their summaries or accepted runs.
The value algebra and field projections are shared primitives.
Time, revocation, keyed obligations and consumption use event histories. We
do not assume that a missing argument is a wildcard, or that time is monotone.
-/
namespace AgentGuard.L1.Spec
open AgentGuard.Protocol

def Atom (e : Event) : AtomPred → Prop
  | .eq f v => e.get f = some v
  | .ne f v => ∃ x, e.get f = some x ∧ x ≠ v
  | .startsWith f p => ∃ s, e.get f = some (.str s) ∧ p.toList <+: s.toList
  | .endsWith f p => ∃ s, e.get f = some (.str s) ∧ p.toList <:+ s.toList
  | .contains f p => ∃ s, e.get f = some (.str s) ∧ 1 < (s.splitOn p).length
  | .matches f p => ∃ s, e.get f = some (.str s) ∧ Glob p.toList s.toList
  | .inList f vs => ∃ v, e.get f = some v ∧ v ∈ vs
  | .gt f n => ∃ k, e.get f = some (.num k) ∧ n < k
  | .ge f n => ∃ k, e.get f = some (.num k) ∧ n ≤ k
  | .lt f n => ∃ k, e.get f = some (.num k) ∧ k < n
  | .le f n => ∃ k, e.get f = some (.num k) ∧ k ≤ n
  | .existsKey f => ∃ v, e.get f = some v
  | .distinct fs => ∃ ids, fs.mapM e.getAtomic = some ids ∧ 2 ≤ ids.length ∧
      (∀ id ∈ ids, ∃ s, id = .str s ∧ s ≠ "" ∧ ∀ x ∈ s.toList, ¬x.isWhitespace = true) ∧ ids.Nodup

def Truth (e : Event) : Pred → Prop
  | .tt => True
  | .atom a => Atom e a
  | .and p q => Truth e p ∧ Truth e q
  | .or p q => Truth e p ∨ Truth e q
  | .not p => ¬ Truth e p

def Applies (p : Pattern) (c : Call) : Prop :=
  (p.tools = [] ∨ ∃ n ∈ p.tools, Glob n.toList c.tool.toList) ∧ Truth c.asEvent p.pred

def Occurs (p : Pattern) (e : Event) : Prop :=
  (p.requireOk = true → e.ok = true) ∧
  (p.tools = [] ∨ ∃ n ∈ p.tools, Glob n.toList e.call.tool.toList) ∧ Truth e p.pred

/-- Only records newer than the last revocation contribute. A revocation
takes precedence over simultaneous grant or consumption. -/
def recent (reset : Event → Bool) (h : List Event) := h.takeWhile fun e => !reset e

def Active (give reset : Event → Bool) (h : List Event) : Prop :=
  ∃ e ∈ recent reset h, give e = true

def credit (give spend reset : Event → Bool) (h : List Event) :=
  (recent reset h).foldr (fun e n => n + (give e).toNat - (spend e).toNat) 0

def Fresh (life now issued : Nat) : Prop := issued ≤ now ∧ now ≤ issued + life

/-- Newest available timestamp comes first. Spending deletes the first
currently valid grant, ignoring future and expired ones. The statement of
the policy only ever needs a single scope's history. -/
def usable (life now t : Nat) := decide (t ≤ now ∧ now ≤ t + life)

def change (give spend : Event → Bool) (life : Nat) (e : Event) (old : List Nat) :=
  let grants := if give e then e.ts :: old else old
  if spend e then grants.eraseP (usable life e.ts) else grants

def tokens (give spend reset : Event → Bool) (life : Nat) (h : List Event) :=
  (recent reset h).foldr (change give spend life) []

def Latest (give reset : Event → Bool) (h : List Event) (life now : Nat) : Prop :=
  ∃ e, (recent reset h).find? give = some e ∧ Fresh life now e.ts

noncomputable section
open scoped Classical

/-- Boolean selectors are characteristic functions of the propositions. -/
def selects (p : Pattern) (e : Event) : Bool := decide (Occurs p e)

def clears (r : Option Pattern) (e : Event) := r.any fun x => selects x e

def revokes (r : Option Pattern) (b : Binding) (v : Val) (e : Event) :=
  clears r e && b.invalidateField.all (fun f => e.get f == some v)

def grants (n : Pattern) (b : Binding) (v : Val) (e : Event) :=
  selects n e && e.get b.earlierField == some v

def spends (t : Pattern) (b : Binding) (v : Val) (e : Event) :=
  selects t e && b.getTarget e.call == some v

def destination (steps : List WorkflowTransition) (state : String) (e : Event) : String :=
  let applicable := steps.find? fun t =>
    (t.fromState == "*" || t.fromState == state) && selects t.onEvent e
  (applicable.map (·.toState)).getD state

def distinctValues (vs : List Val) : List Val :=
  vs.foldr (fun v acc => if v ∈ acc then acc else v :: acc) []

def Evidence (target need : Pattern) (rev : Option Pattern) (once : Bool)
    (ttl : Option Nat) (h : List Event) (c : Call) : Option (Binding × Val) → Prop
  | none =>
    let give := selects need
    let reset := clears rev
    match ttl, once with
    | none, false => Active give reset h
    | none, true => 0 < credit give (selects target) reset h
    | some life, false => Latest give reset h life c.ts
    | some life, true =>
      ∃ t ∈ tokens give (selects target) reset life h, Fresh life c.ts t
  | some (b,v) =>
    let give := grants need b v
    let reset := revokes rev b v
    match ttl, once with
    | none, false => Active give reset h
    | none, true => 0 < credit give (spends target b v) reset h
    | some life, false => Latest give reset h life c.ts
    | some life, true =>
      ∃ t ∈ tokens give (spends target b v) reset life h, Fresh life c.ts t

def Scoped (b : Option Binding) (c : Call) (holds : Option (Binding × Val) → Prop) : Prop :=
  match b with
  | none => holds none
  | some binding => ∃ v, binding.getTarget c = some v ∧ holds (some (binding,v))

def amount (key : String) (e : Event) := (callNumNat e.call key).getD 0

def values (h : List Event) (key : String) := h.filterMap fun e => e.call.args.lookup key

def Within (m : LimitMode) (max : Nat) (h : List Event) (c : Call) : Prop :=
  match m with
  | .total => h.length < max
  | .totalPer sk => ∃ v, c.args.lookup sk = some v ∧
      (h.filter fun e => e.call.args.lookup sk == some v).length < max
  | .distinctBy k =>
    let seen := distinctValues (values h k)
    (∃ v, c.args.lookup k = some v ∧ v ∈ seen) ∨ seen.length < max
  | .consecutiveSame k =>
    let vs := values h k
    ∀ v, c.args.lookup k = some v → vs.head? = some v → (vs.takeWhile (· == v)).length < max
  | .sumOf k => ∃ n, callNumNat c k = some n ∧ (h.map (amount k)).sum + n ≤ max
  | .sumOfPer k sk => ∃ n v, callNumNat c k = some n ∧ c.args.lookup sk = some v ∧
      ((h.filter fun e => e.call.args.lookup sk == some v).map (amount k)).sum + n ≤ max

/-- Independent proposition for each rule. Missing scope, reset priority,
ordered workflow transitions and expiry at the inclusive boundary are explicit. -/
def Meaning (kind : RuleKind) (h : List Event) (c : Call) : Prop :=
  match kind with
  | .deny p => ¬ Applies p c
  | .requireSince target need b rev once ttl =>
    Applies target c → Scoped b c (Evidence target need rev once ttl h c)
  | .forbidAfter trigger target clear b =>
    Applies target c → Scoped b c (fun
      | none => ¬ Active (selects trigger) (clears clear) h
      | some (bind,v) => ¬ Active (grants trigger bind v) (revokes clear bind v) h)
  | .workflow init steps deny =>
    let finalState := h.foldr (fun e s => destination steps s e) init
    ∀ entry ∈ deny, (entry.1 = "*" ∨ entry.1 = finalState) → ¬ Applies entry.2 c
  | .limit target max mode reset =>
    Applies target c → Within mode max ((recent (clears reset) h).filter (selects target)) c
  | .obligate trigger fulfill gate b =>
    Applies gate c → match b with
      | none => ¬ Active (selects trigger) (selects fulfill) h
      | some bind => ∀ v, ¬ Active (grants trigger bind v) (revokes (some fulfill) bind v) h

def Permitted (rules : List Rule) (h : List Event) (c : Call) : Prop :=
  ∀ r ∈ rules, Meaning r.kind h c

end
end AgentGuard.L1.Spec
