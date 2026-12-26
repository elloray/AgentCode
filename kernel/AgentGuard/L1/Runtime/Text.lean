import AgentGuard.L1.Runtime.Service

/-!
The private protocol uses an integer-only JSON subset. Recursion decreases
on the remaining characters, nesting budget or element budget. All limits
are above the maxima of a valid production frame. The ordinary proxy uses
its own compatibility parser and does not participate in this channel.
-/
namespace AgentGuard.L1.Runtime.Text

def spaces (xs : List Char) :=
  xs.dropWhile (fun c => c == ' ' || c == '\t' || c == '\n' || c == '\r')

def hex (c : Char) : Option Nat :=
  if c.isDigit then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 55)
  else none

def quad (a b c d : Char) : Option Nat := do
  return (← hex a) * 4096 + (← hex b) * 256 + (← hex c) * 16 + (← hex d)

def simple : Char → Option Char
  | '"' => some '"'
  | '\\' => some '\\'
  | '/' => some '/'
  | 'b' => some (Char.ofNat 8)
  | 'f' => some (Char.ofNat 12)
  | 'n' => some '\n'
  | 'r' => some '\r'
  | 't' => some '\t'
  | _ => none

/-- The scanner uses the same decoding rules for characters in
the executable and in the evidence checker. Parameterizing the accumulator
lets us compare the two implementations without a second grammar. -/
def scanWith {α : Type} (emit : α → Char → α) (finish : α → String)
    (acc : α) : List Char → Option (String × List Char)
  | [] => none
  | '"' :: tail => some (finish acc,tail)
  | '\\' :: 'u' :: a :: b :: c :: d :: tail =>
    match quad a b c d with
    | none => none
    | some n =>
      if 0xd800 ≤ n ∧ n < 0xdc00 then
        match tail with
        | '\\' :: 'u' :: e :: f :: g :: h :: rest =>
          match quad e f g h with
          | some low =>
            if 0xdc00 ≤ low ∧ low < 0xe000 then
              scanWith emit finish (emit acc (Char.ofNat (0x10000 + (n-0xd800)*1024 + low-0xdc00))) rest
            else none
          | none => none
        | _ => none
      else if 0xdc00 ≤ n ∧ n < 0xe000 then none
      else scanWith emit finish (emit acc (Char.ofNat n)) tail
  | '\\' :: c :: tail =>
    match simple c with
    | some x => scanWith emit finish (emit acc x) tail
    | none => none
  | '\\' :: [] => none
  | c :: tail => if c.toNat < 32 then none else scanWith emit finish (emit acc c) tail

/-- The original one-character-at-a-time string specification. -/
def scan (s : String) := scanWith String.push id s

def scanRev (acc : List Char) : List Char → Option (String × List Char) :=
  scanWith (fun cells c => c :: cells) (fun cells => String.ofList cells.reverse) acc

/-- Build the decoded string only once when reducing long program texts
in the kernel. This preserves rejection, all escapes (including surrogate
pairs), the exact value and the unconsumed suffix for every possible input. -/
theorem scanRev_eq (acc : List Char) (xs : List Char) :
    scanRev acc xs = scan (String.ofList acc.reverse) xs := by
  unfold scanRev scan
  fun_induction scanWith (fun cells c => c :: cells) (fun cells => String.ofList cells.reverse) acc xs <;>
    simp_all [scanWith]
  all_goals try (intros; omega)
  split
  · omega
  · split <;> first | rfl | omega

def digits (n : Nat) : Nat → List Char → Option (Nat × List Char)
  | 0, c :: xs => if c.isDigit then none else some (n,c::xs)
  | k+1, c :: xs =>
    if c.isDigit then digits (10*n+(c.toNat-48)) k xs else some (n,c::xs)
  | _, [] => some (n,[])

def integer (first : Char) (tail : List Char) : Option (Json × List Char) := do
  guard first.isDigit
  if first == '0' then return (.num 0,tail)
  let (n,rest) ← digits (first.toNat-48) 19 tail
  guard (n ≤ 18446744073709551615)
  return (.num (.ofNat n),rest)

abbrev Reader (α : Type) := List Char → Option (α × List Char)

def elements {α : Type} (next : Reader α) (endChar : Char) :
    Nat → Reader (List α)
  | 0, _ => none
  | fuel+1, input => do
    let (a,rest) ← next (spaces input)
    let c :: more := spaces rest | none
    if c == endChar then return ([a],more)
    guard (c == ',')
    let (as,remaining) ← elements next endChar fuel more
    return (a :: as,remaining)

def group {α : Type} (next : Reader α) (endChar : Char) (input : List Char) :
    Option (List α × List Char) :=
  match spaces input with
  | [] => none
  | c :: more => if c == endChar then some ([],more) else elements next endChar 128 (c::more)

def property (value : Reader Json) : Reader (String × Json) := fun input => do
  let '"' :: xs := input | none
  let (key,rest) ← scanRev [] xs
  let ':' :: tail := spaces rest | none
  let (v,more) ← value (spaces tail)
  return ((key,v),more)

def value : Nat → Reader Json
  | 0, _ => none
  | _+1, [] => none
  | _+1, 'n' :: 'u' :: 'l' :: 'l' :: xs => some (.null,xs)
  | _+1, 't' :: 'r' :: 'u' :: 'e' :: xs => some (.bool true,xs)
  | _+1, 'f' :: 'a' :: 'l' :: 's' :: 'e' :: xs => some (.bool false,xs)
  | _+1, '"' :: xs => do
    let (s,rest) ← scanRev [] xs
    return (.str s,rest)
  | n+1, '[' :: xs => do
    let (items,rest) ← group (value n) ']' xs
    return (.arr items.toArray,rest)
  | n+1, '{' :: xs => do
    let (fields,rest) ← group (property (value n)) '}' xs
    return (.obj fields,rest)
  | _+1, c :: xs => integer c xs

def valid : Nat → Json → Bool
  | 0, _ => false
  | n+1, .obj xs =>
    decide (xs.map Prod.fst).Nodup && xs.length ≤ 128 && xs.all (fun kv => valid n kv.2)
  | n+1, .arr xs => xs.size ≤ 128 && xs.toList.all (valid n)
  | _+1, .num i => decide (0 ≤ i ∧ i ≤ 18446744073709551615)
  | _+1, _ => true

def parse (input : String) : Except String Json :=
  match value 16 (spaces input.toList) with
  | some (j,rest) =>
    if (spaces rest).isEmpty && valid 16 j then .ok j else .error "ambiguous or trailing input"
  | none => .error "invalid or oversized L1 message"

def nibble (n : Nat) : Char := Char.ofNat (if n < 10 then n + 48 else n + 87)

def appendChar (acc : String) : Char → String
  | '"' => acc ++ "\\\""
  | '\\' => acc ++ "\\\\"
  | '\n' => acc ++ "\\n"
  | '\r' => acc ++ "\\r"
  | '\t' => acc ++ "\\t"
  | c =>
    if c.toNat < 32 then
      acc ++ "\\u00" ++ String.ofList [nibble (c.toNat / 16),nibble (c.toNat % 16)]
    else acc.push c

/- The specification uses String.push/append per character. Factoring
each fragment first avoids repeatedly rebuilding a long UTF-8 prefix
during proof checking of sealed pages. -/
def fragment (c : Char) : List Char := (appendChar "" c).toList

theorem append_fragment (acc : String) (c : Char) :
    appendChar acc c = acc ++ String.ofList (fragment c) := by
  simp only [fragment, String.ofList_toList]
  unfold appendChar
  split <;> simp [String.append_assoc]
  split <;> simp

theorem fragments_eq (xs : List Char) (acc : String) :
    xs.foldl appendChar acc = acc ++ String.ofList (xs.flatMap fragment) := by
  induction xs generalizing acc with
  | nil => simp
  | cons c xs ih =>
    rw [List.foldl_cons,ih,append_fragment]
    simp [String.append_assoc]

def escaped (s : String) := ("\"" ++ String.ofList (s.toList.flatMap fragment)).push '"'

theorem escaped_eq (s : String) :
    escaped s = (s.toList.foldl appendChar "\"").push '"' := by
  rw [fragments_eq]; rfl

def encode : Nat → Json → Option String
  | 0, _ => none
  | _+1, .null => some "null"
  | _+1, .bool b => some (if b then "true" else "false")
  | _+1, .num i => some (toString i)
  | _+1, .str s => some (escaped s)
  | n+1, .obj xs => do
    let parts ← xs.mapM fun kv => do
      let v ← encode n kv.2
      return escaped kv.1 ++ ":" ++ v
    return "{" ++ String.intercalate "," parts ++ "}"
  | n+1, .arr xs => do
    let parts ← xs.toList.mapM (encode n)
    return "[" ++ String.intercalate "," parts ++ "]"

def write (j : Json) := encode 16 j

theorem consumed {input j} (ok : parse input = .ok j) :
    (∃ rest, value 16 (spaces input.toList) = some (j,rest) ∧ spaces rest = []) ∧
    valid 16 j = true := by
  unfold parse at ok
  split at ok
  · rename_i tree rest decoded
    split at ok
    · rename_i good
      obtain rfl := Except.ok.inj ok
      obtain ⟨e,valid⟩ := Bool.and_eq_true_iff.mp good
      exact ⟨⟨rest,decoded,List.isEmpty_iff.mp e⟩,valid⟩
    · contradiction
  · contradiction

inductive Inside : Json → Json → Prop where
  | here {j} : Inside j j
  | field {j xs name v} : Inside j (.obj xs) → (name,v) ∈ xs → Inside j v
  | index {j xs v} : Inside j (.arr xs) → v ∈ xs.toList → Inside j v

theorem descendants {input j v} (ok : parse input = .ok j) (part : Inside j v) :
    ∃ n, valid (n+1) v = true := by
  induction part with
  | here => exact ⟨15,(consumed ok).2⟩
  | @field xs name v _ mem ih =>
    obtain ⟨n,fields⟩ := ih
    have sub : valid n v = true :=
      List.all_eq_true.mp (Bool.and_eq_true_iff.mp fields).2 (name,v) mem
    cases n with
    | zero => contradiction
    | succ k => exact ⟨k,sub⟩
  | @index xs v _ mem ih =>
    obtain ⟨n,items⟩ := ih
    have sub : valid n v = true :=
      List.all_eq_true.mp (Bool.and_eq_true_iff.mp items).2 v mem
    cases n with
    | zero => contradiction
    | succ k => exact ⟨k,sub⟩

theorem distinct_fields {input j xs} (ok : parse input = .ok j) (part : Inside j (.obj xs)) :
    (xs.map Prod.fst).Nodup ∧ xs.length ≤ 128 := by
  obtain ⟨n,fields⟩ := descendants ok part
  simp only [valid,Bool.and_eq_true,decide_eq_true_eq] at fields
  exact fields.1

theorem unsigned {input j i} (ok : parse input = .ok j) (part : Inside j (.num i)) :
    0 ≤ i ∧ i ≤ 18446744073709551615 := by
  obtain ⟨n,value⟩ := descendants ok part
  simpa [valid] using value

end AgentGuard.L1.Runtime.Text
