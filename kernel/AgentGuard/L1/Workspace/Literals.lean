import AgentGuard.L1.Workspace.Intent

namespace AgentGuard.L1

/-! 连接协议的工具名、参数和前后缀匹配与独立的列表关系。 -/
open AgentGuard.Protocol
namespace Project.Bridge
open Intent
set_option maxHeartbeats 2000000
set_option maxRecDepth 8192

def literals (ns : List String) : Bool :=
  !ns.isEmpty && ns.all fun n => !(n == "*") && splitStar n.toList == [n.toList]

theorem literal_tools (ns : List String) (plain : literals ns = true) (t : String) :
    matchesTool ns t = true ↔ t ∈ ns := by
  simp only [literals, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true, beq_iff_eq] at plain
  simp only [matchesTool, plain.1, Bool.false_or, List.any_eq_true]
  constructor
  · rintro ⟨n, mem, isMatch⟩
    obtain ⟨nstar, split⟩ := plain.2 n mem
    simp only [matchesToolPat, nstar, Bool.false_eq_true, ↓reduceIte,
      globMatchMulti, split, beq_iff_eq, String.toList_inj] at isMatch
    exact isMatch ▸ mem
  · intro mem
    obtain ⟨nstar, split⟩ := plain.2 t mem
    exact ⟨t,mem,by simp [matchesToolPat,nstar,globMatchMulti,split]⟩

theorem single (n : String) (plain : literals [n] = true) (t : String) :
    matchesTool [n] t = true ↔ t = n := by
  rw [literal_tools _ plain, List.mem_singleton]

theorem starts (k s : String) (e : Event) :
    evalAtom e (.startsWith (.arg k) s) = true ↔ hasPrefix (e.call.args.lookup k) s := by
  simp only [evalAtom, Event.get, hasPrefix]
  cases e.call.args.lookup k with
  | none => simp
  | some v => cases v <;> simp [String.startsWith_string_iff]

theorem belongs (k : String) (vs : List Val) (e : Event) :
    evalAtom e (.inList (.arg k) vs) = true ↔ among (e.call.args.lookup k) vs := by
  simp only [evalAtom, Event.get, among]
  cases e.call.args.lookup k <;> simp

theorem ends (pat s : String) (stars : splitStar pat.toList = [[],s.toList]) (e : Event) :
    evalAtom e (.matches (.arg "path") pat) = true ↔ hasSuffix (e.call.args.lookup "path") s := by
  simp only [evalAtom, Event.get, hasSuffix]
  cases e.call.args.lookup "path" with
  | none => simp
  | some v =>
    cases v with
    | bool | num => simp
    | str x =>
      simp only [globMatchMulti,stars,stripPrefixChars,matchStarTail,Bool.and_eq_true,
        decide_eq_true_eq,beq_iff_eq,Option.some.injEq,Val.str.injEq,exists_eq_left']
      constructor
      · exact fun both => List.suffix_iff_eq_drop.mpr both.2.symm
      · exact fun isSuffix => ⟨isSuffix.length_le,(List.suffix_iff_eq_drop.mp isSuffix).symm⟩

theorem gate (a b : Bool) : (if !a then true else b) = true ↔ (a = true → b = true) := by
  cases a <;> simp

theorem negative (b : Bool) : (!b) = true ↔ ¬ (b = true) := by
  cases b <;> simp

theorem chooseVal (v : Option Val) (k : Val → Bool) :
    (match v with | none => false | some w => k w) = true ↔ ∃ w, v = some w ∧ k w = true := by
  cases v <;> simp

theorem flagStep (bad good prev : Bool) :
    (if bad then false else if good then true else prev) = true ↔
      ¬ bad = true ∧ (good = true ∨ prev = true) := by
  cases bad <;> cases good <;> simp

theorem noField (c : Call) (k : String) :
    evalPred c.asEvent (.not (.atom (.existsKey (.arg k)))) = true ↔ c.args.lookup k = none := by
  simp only [evalPred,evalAtom,Event.get,Call.asEvent]
  cases c.args.lookup k <;> simp

theorem notFalse (e : Event) (key : String) :
    evalPred e (.not (.atom (.eq (.arg key) (.bool false)))) = true ↔
      e.call.args.lookup key ≠ some (.bool false) := by
  simp only [evalPred,evalAtom,Event.get,negative,beq_iff_eq,ne_eq]

end Project.Bridge

end AgentGuard.L1
