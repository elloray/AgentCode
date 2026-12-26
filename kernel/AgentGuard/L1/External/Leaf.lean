import AgentGuard.L1.Runtime.OwnerCode

/-! A deliberately small A64 model. Its instruction set is the unshifted
64-bit EOR/ORR subset on X0..X30 and a terminal RET X30. All other words,
truncation, missing RET and trailing instructions fail closed. No arithmetic
is performed on a pointer. The mapping to actual hardware, normal fetch,
control transfer to the entry and the calling convention remain premises. -/
namespace AgentGuard.L1.Runtime.External.A64
abbrev Word := BitVec 64
abbrev Regs := Nat → Word
inductive Op where
  | eor (dst a b : Nat)
  | orr (dst a b : Nat)
  | ret
  deriving DecidableEq, Repr

def little (a b c d : UInt8) : Nat :=
  a.toNat + 256 * (b.toNat + 256 * (c.toNat + 256 * d.toNat))

def decode (w : Nat) : Option Op := do
  if w == 0xd65f03c0 then return .ret
  let dst := w % 32
  let a := w / 32 % 32
  let b := w / 65536 % 32
  guard (w / 1024 % 64 == 0 && dst < 31 && a < 31 && b < 31)
  match w / 2097152 with
  | 0x650 => return .eor dst a b
  | 0x550 => return .orr dst a b
  | _ => none

def fetch : List UInt8 → Option (List Op)
  | [] => some []
  | a::b::c::d::rest => do return (← decode (little a b c d)) :: (← fetch rest)
  | _ => none

def put (r : Regs) (d : Nat) (v : Word) : Regs := fun i => if i = d then v else r i

structure Return where
  target : Word
  regs : Regs

def step : List Op → Regs → Option Return
  | [.ret], r => some ⟨r 30,r⟩
  | .eor d a b :: xs, r => step xs (put r d (r a ^^^ r b))
  | .orr d a b :: xs, r => step xs (put r d (r a ||| r b))
  | _, _ => none

def run (bytes : List UInt8) (r : Regs) : Option Return :=
  (fetch bytes).bind (fun xs => step xs r)

-- Measured __TEXT,__text. Kept literal for independent proof replay.
def bytes : List UInt8 := [
  0x28,0x00,0x00,0xca, 0x69,0x00,0x02,0xca, 0x28,0x01,0x08,0xaa, 0xa9,0x00,0x04,0xca,
  0xea,0x00,0x06,0xca, 0x29,0x01,0x0a,0xaa, 0x00,0x01,0x09,0xaa, 0xc0,0x03,0x5f,0xd6]

def program := [Op.eor 8 1 0,.eor 9 3 2,.orr 8 9 8,.eor 9 5 4,
                .eor 10 7 6,.orr 9 9 10,.orr 0 8 9,.ret]

theorem decoded : fetch bytes = some program := by decide +kernel

theorem size : bytes.length = 32 ∧ program.length = 8 := by decide +kernel

def first (r : Regs) := (r 3 ^^^ r 2) ||| (r 1 ^^^ r 0)
def last (r : Regs) := (r 5 ^^^ r 4) ||| (r 7 ^^^ r 6)
def value (r : Regs) := first r ||| last r
def finalRegs (r : Regs) :=
  put (put (put (put r 8 (first r)) 10 (r 7 ^^^ r 6)) 9 (last r)) 0 (value r)

theorem executes (r : Regs) :
    run bytes r = some ⟨r 30, finalRegs r⟩ := by
  rw [run,decoded]
  simp only [program,Option.bind_some,step]
  congr 2
  funext i
  simp [put,finalRegs,value,first,last]
  by_cases h : i = 9
  · subst i; rfl
  · by_cases g : i = 8
    · subst i; rfl
    · simp [h,g]

theorem footprint {r out} (h : run bytes r = some out) :
    out.target = r 30 ∧ out.regs 0 = value r ∧
    ∀ i, i ≠ 0 → i ≠ 8 → i ≠ 9 → i ≠ 10 → out.regs i = r i := by
  rw [executes] at h
  cases h
  refine ⟨rfl,rfl,?_⟩
  intro i a b c d
  simp [finalRegs,put,a,b,c,d]

def accept (bin : List UInt8) (r : Regs) : Prop :=
  ∃ resp, run bin r = some resp ∧ resp.regs 0 = 0

theorem exact (r : Regs) :
    accept bytes r ↔ r 0 = r 1 ∧ r 2 = r 3 ∧ r 4 = r 5 ∧ r 6 = r 7 := by
  have v : accept bytes r ↔ value r = 0 := by
    constructor
    · rintro ⟨out,h,zero⟩
      exact (footprint h).2.1.symm.trans zero
    · exact fun z => ⟨_,executes r,z⟩
  rw [v]
  change (first r ||| last r) = 0#64 ↔ _
  simp only [first,last,BitVec.or_eq_zero_iff,BitVec.xor_eq_zero_iff]
  exact ⟨fun ⟨⟨a,b⟩,c,d⟩ => ⟨b.symm,a.symm,c.symm,d.symm⟩,
         fun ⟨a,b,c,d⟩ => ⟨⟨b.symm,a.symm⟩,c.symm,d.symm⟩⟩

theorem any_compiler {bin : List UInt8} (checked : fetch bin = some program) (r : Regs) :
    accept bin r ↔ r 0 = r 1 ∧ r 2 = r 3 ∧ r 4 = r 5 ∧ r 6 = r 7 := by
  rw [← exact r]
  unfold accept run
  rw [checked,decoded]

theorem size_faults :
    fetch (bytes.take 31) = none ∧
    fetch (bytes ++ [0]) = none ∧
    fetch (0x29 :: bytes.tail) ≠ some program ∧
    fetch (bytes ++ [0xc0,0x03,0x5f,0xd6]) ≠ some program := by decide +kernel

end AgentGuard.L1.Runtime.External.A64
