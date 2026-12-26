import AgentGuard.L1.External.Journal

/-!
Straight-line programs for the exclusive writer. The code generator emits
data only. At a loss of power the current primitive either has no visible
effect, has completed, or leaves an unreadable record. An unreadable
record fails the physical decoder and cannot enter recovery.
-/
namespace AgentGuard.L1.Runtime.External.Program
open Journal

inductive Op where
  | lockA | lockB | readPair | guardPair | commit | finish
  | copyReply | drain | send
  | authorize | consume | issue | query | record
  deriving DecidableEq, Repr

def slot := [Op.lockA,.lockB,.readPair,.guardPair,.commit,.finish]
def reply := [Op.copyReply,.drain,.send]
def publish := [Op.authorize,.consume,.issue,.query,.record]

def token : Op → Char
  | .lockA => 'A'
  | .lockB => 'B'
  | .readPair => 'R'
  | .guardPair => 'G'
  | .commit => 'C'
  | .finish => 'F'
  | .copyReply => 'P'
  | .drain => 'D'
  | .send => 'S'
  | .authorize => 'V'
  | .consume => 'X'
  | .issue => 'I'
  | .query => 'Q'
  | .record => 'H'

def encode (ops : List Op) := String.ofList (ops.map token)
def decode (s : String) : Option (List Op) :=
  s.toList.mapM fun c => (slot ++ reply ++ publish).find? fun op => token op == c

def source := encode slot ++ "\n" ++ encode reply ++ "\n" ++ encode publish ++ "\n"

theorem generated : source = "ABRGCF\nPDS\nVXIQH\n" := by decide +kernel

theorem readback (ops : List Op) : decode (encode ops) = some ops := by
  simp only [decode,encode,String.toList_ofList]
  induction ops with
  | nil => rfl
  | cons a xs ih =>
    have inv : (slot ++ reply ++ publish).find? (fun o => token o == token a) = some a := by
      cases a <;> decide +kernel
    simp only [List.map_cons,List.mapM_cons,inv,ih]
    rfl

theorem unambiguous {a b} (same : encode a = encode b) : a = b := by
  exact Option.some.inj ((readback a).symm.trans ((congrArg decode same).trans (readback b)))

/-- The suffix after a failed primitive has no effects, even if the
environment would subsequently recover. The predicate may depend on the
position and therefore on any previous observation. -/
def execute (ok : Nat → Op → Bool) (n : Nat) : List Op → List Op
  | [] => []
  | op :: tail => if ok n op then op :: execute ok (n+1) tail else []

theorem prefix_only (ok n xs) : execute ok n xs <+: xs := by
  induction xs generalizing n with
  | nil => exact ⟨[],rfl⟩
  | cons x xs ih =>
    rw [execute]
    split
    · obtain ⟨ys,same⟩ := ih (n+1)
      exact ⟨ys,by simp [same]⟩
    · exact ⟨_,rfl⟩

variable {α : Type}

def apply (x : α) (c : Copies α) : Op → Copies α
  | .lockA => {c with a := c.a ++ [x]}
  | .lockB => {c with b := c.b ++ [x]}
  | .commit => {c with selected := c.selected ++ [x]}
  | _ => c

def boundary : Nat → Cut
  | 0 => .before
  | 1 => .afterA
  | 2 | 3 | 4 => .afterB
  | 5 => .lostAck
  | _ => .complete

theorem durable {xs} (part : xs <+: slot) (prior : List α) (x : α) :
    xs.foldl (apply x) (same prior) = (write prior x (boundary xs.length)).1 ∧
    (.commit ∈ xs → ∃ rest, xs = .lockA :: .lockB :: .readPair :: .guardPair :: .commit :: rest) ∧
    xs.count .commit ≤ 1 ∧ (.finish ∈ xs → xs = slot) := by
  have eq := List.prefix_iff_eq_take.mp part
  have le : xs.length ≤ 6 := List.IsPrefix.length_le part
  have h : xs.length = 0 ∨ xs.length = 1 ∨ xs.length = 2 ∨ xs.length = 3 ∨
      xs.length = 4 ∨ xs.length = 5 ∨ xs.length = 6 := by omega
  rcases h with h|h|h|h|h|h|h <;> rw [h] at eq <;> rw [eq] <;> simp [slot,apply,boundary,write,same]

theorem drain_before_send {xs} (part : xs <+: reply) :
    xs.count .send ≤ 1 ∧ (.send ∈ xs → xs = [.copyReply,.drain,.send]) := by
  have eq := List.prefix_iff_eq_take.mp part
  have le : xs.length ≤ 3 := List.IsPrefix.length_le part
  have h : xs.length = 0 ∨ xs.length = 1 ∨ xs.length = 2 ∨ xs.length = 3 := by omega
  rcases h with h|h|h|h <;> rw [h] at eq <;> rw [eq] <;> simp [reply]

theorem consume_before_issue {xs} (part : xs <+: publish) :
    xs.count .issue ≤ 1 ∧ (.issue ∈ xs → ∃ rest, xs = .authorize :: .consume :: .issue :: rest) ∧
    (.record ∈ xs → xs = publish) := by
  have eq := List.prefix_iff_eq_take.mp part
  have le : xs.length ≤ 5 := List.IsPrefix.length_le part
  have h : xs.length = 0 ∨ xs.length = 1 ∨ xs.length = 2 ∨ xs.length = 3 ∨
      xs.length = 4 ∨ xs.length = 5 := by omega
  rcases h with h|h|h|h|h|h <;> rw [h] at eq <;> rw [eq] <;> simp [publish]

/-- Every recoverable, visible append has passed the readback and native
guard. The theorem includes a missing reply after a successful write. -/
theorem visible [DecidableEq α] {xs prior} {x : α} (part : xs <+: slot)
    (ok : inspect (xs.foldl (apply x) (same prior)) = some (prior ++ [x])) :
    ∃ rest, xs = .lockA :: .lockB :: .readPair :: .guardPair :: .commit :: rest := by
  obtain ⟨act,ordered,_⟩ := durable part prior x
  apply ordered
  have eq := List.prefix_iff_eq_take.mp part
  have le : xs.length ≤ 6 := List.IsPrefix.length_le part
  have h : xs.length = 0 ∨ xs.length = 1 ∨ xs.length = 2 ∨ xs.length = 3 ∨
      xs.length = 4 ∨ xs.length = 5 ∨ xs.length = 6 := by omega
  have neq : prior ≠ prior ++ [x] := by
    intro eq
    have := congrArg List.length eq
    simp at this
  rw [act] at ok
  rcases h with h|h|h|h|h|h|h <;> rw [h] at eq ok <;> rw [eq] <;>
    simp [slot,inspect,boundary,write,same,neq,Ne.symm neq] at ok ⊢

end AgentGuard.L1.Runtime.External.Program
