import AgentGuard.L1.External.Binary

/-!
The live selector extends the eight-instruction comparison. It overwrites
the required mask with 7 and returns exactly the registered nonzero handle
when equal, or the reserved value 0 otherwise. The flag semantics here only
need Z for SUBS XZR,X0,#0 immediately followed by CSEL X0,X4,XZR,EQ.
No memory instruction or intervening branch is in the accepted grammar.
-/
namespace AgentGuard.L1.Runtime.External.Permit
open A64 AgentGuard.L1.Runtime.Owner AgentGuard.L1.Runtime.Owner.Machine

def mov7 : List UInt8 := [0xe6,0x00,0x80,0xd2]
def suffix : List UInt8 :=
  [0x1f,0x00,0x00,0xf1,0x80,0x00,0x9f,0x9a,0xc0,0x03,0x5f,0xd6]

def image := mov7 ++ bytes.take 28 ++ suffix

/-- A64.step uses a terminal RET marker to project the register file.
The physical RET is at the end of the suffix and the target remains X30. -/
def decode (code : List UInt8) : Option (List Op) := do
  guard (code.take 4 = mov7 ∧ code.drop 32 = suffix)
  let ops ← fetch ((code.drop 4).take 28)
  return ops ++ [.ret]

def conditional (state : Return) : Return :=
  let zero := state.regs 0 = 0
  ⟨state.regs 30,put state.regs 0 (if zero then state.regs 4 else 0)⟩

def run (code : List UInt8) (r : Regs) : Option Return := do
  let ops ← decode code
  let state ← A64.step ops (put r 6 7)
  return conditional state

theorem decoded : decode image = some program ∧ image.length = 44 ∧
    little 0xe6 0x00 0x80 0xd2 = 0xd28000e6 ∧
    little 0x1f 0x00 0x00 0xf1 = 0xf100001f ∧
    little 0x80 0x00 0x9f 0x9a = 0x9a9f0080 ∧
    little 0xc0 0x03 0x5f 0xd6 = 0xd65f03c0 := by decide +kernel

theorem executes (r : Regs) : run image r =
    some (conditional ⟨r 30,finalRegs (put r 6 7)⟩) := by
  have eq := A64.executes (put r 6 7)
  rw [A64.run,A64.decoded,Option.bind_some] at eq
  simp only [run,decoded.1,bind,Option.bind_some,eq]
  rfl

theorem footprint {r out} (executed : run image r = some out) :
    out.target = r 30 ∧ out.regs 6 = 7 ∧
    ∀ i, i ≠ 0 → i ≠ 6 → i ≠ 8 → i ≠ 9 → i ≠ 10 → out.regs i = r i := by
  rw [executes] at executed
  cases executed
  refine ⟨rfl,rfl,?_⟩
  intro i a b c d e
  simp [conditional,finalRegs,put,a,b,c,d,e]

def matchesFields (r : Regs) := r 0 = r 1 ∧ r 2 = r 3 ∧ r 4 = r 5 ∧ 7 = r 7
instance (r) : Decidable (matchesFields r) := by unfold matchesFields; infer_instance

theorem returns {r out} (executed : run image r = some out) :
    out.regs 0 = if matchesFields r then r 4 else 0 := by
  rw [executes] at executed
  cases executed
  have eq := A64.exact (put r 6 7)
  rw [A64.accept,A64.executes] at eq
  have same : finalRegs (put r 6 7) 0 = 0 ↔ matchesFields r := by
    simpa [matchesFields,put] using eq
  change (if finalRegs (put r 6 7) 0 = 0 then r 4 else 0) = _
  by_cases h : matchesFields r
  · rw [ite_eq_left (same.mpr h),ite_eq_left h]
  · rw [ite_eq_right (mt same.mp h),ite_eq_right h]

/-- Errors and non-normal completion cannot accidentally mean success. -/
def allow (code : List UInt8) (normal : Bool) (r : Regs) : Bool :=
  if code = image ∧ normal = true then
    match run code r with
    | some out => decide (out.regs 0 ≠ 0 ∧ out.regs 0 = r 4)
    | none => false
  else false

theorem exact {bin ok r} : allow bin ok r = true ↔
    bin = image ∧ ok = true ∧ r 4 ≠ 0 ∧ matchesFields r := by
  have value := returns (executes r)
  by_cases eq : bin = image
  · subst bin
    cases ok
    · simp [allow]
    · simp only [allow,executes,ite_true,and_self,decide_eq_true_eq,true_and]
      rw [value]
      by_cases h : matchesFields r <;> simp [h]
  · simp [allow,eq]

theorem refines {bin ok s c b v} :
    allow bin ok (regs s c b v) = true ↔ bin = image ∧ ok = true ∧
      c.handle ≠ 0 ∧ actuator s c b v = true := by
  rw [exact,handshake]
  simp only [matchesFields,regs,mask_exact,decide_eq_true_eq,Bool.and_eq_true]

theorem arbitrary_compiler {α : Type} (compile : α → List UInt8) (source : α)
    {ok s c b f} (permit :
      allow (compile source) ok (regs s c b (pair (check s c b) f)) = true) :
    compile source = image ∧ ok = true ∧ c.handle ≠ 0 ∧
    cas s b.request b.command = some (advanced s b.request.connection b.reply) := by
  obtain ⟨eq,returned,handle,pass⟩ := refines.mp permit
  exact ⟨eq,returned,handle,sound (f:=f) pass⟩

theorem controls :
    allow image true (fun _ => 0) = false ∧
    allow image true (fun i => if i = 4 ∨ i = 5 then 9 else 0) = false ∧
    allow image true (fun i => if i = 4 ∨ i = 5 then 9 else if i = 7 then 7 else 0) = true ∧
    allow (image.take 43) true (fun _ => 7) = false ∧
    allow image false (fun _ => 7) = false := by decide +kernel

def assembly := ".text\n.p2align 2\n.globl _l1_permit\n_l1_permit:\n.byte " ++
  String.intercalate "," (image.map fun b => toString b.toNat) ++ "\n"

end AgentGuard.L1.Runtime.External.Permit
