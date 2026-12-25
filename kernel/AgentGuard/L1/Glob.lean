import AgentGuard.Protocol

/-! Declarative meaning of the policy's '*' language. Every star denotes an
independent, possibly empty, gap. Greedily taking the first occurrence of a
middle literal is sound and complete because a later suffix leaves no more
room for the remaining literals. -/
namespace AgentGuard.L1.Spec
open AgentGuard.Protocol

def Gaps : List (List Char) → List Char → Prop
  | [], _ => True
  | [last], text => last <:+ text
  | seg :: next :: rest, text =>
      ∃ gap tail, text = gap ++ seg ++ tail ∧ Gaps (next :: rest) tail

def Glob (pat text : List Char) : Prop :=
  match pat.splitOnP (· == '*') with
  | [] => text = []
  | [literal] => literal = text
  | literal :: next :: rest => ∃ tail, text = literal ++ tail ∧ Gaps (next :: rest) tail

theorem gaps_mono (parts : List (List Char)) {xs ys} (inc : xs <:+ ys) :
    Gaps parts xs → Gaps parts ys := by
  cases parts with
  | nil => exact id
  | cons seg more =>
    cases more with
    | nil => exact fun m => List.IsSuffix.trans m inc
    | cons n rest =>
      obtain ⟨prefixChars,rfl⟩ := inc
      rintro ⟨gap,tail,rfl,m⟩
      exact ⟨prefixChars ++ gap,tail,by simp [List.append_assoc],m⟩

theorem split_ne_nil (pat : List Char) : splitStar pat ≠ [] := by
  cases pat with
  | nil => decide
  | cons c cs => cases h : splitStar cs <;> simp [splitStar,h] <;> split <;> simp

theorem split_eq (pat : List Char) : splitStar pat = pat.splitOnP (· == '*') := by
  induction pat with
  | nil => rfl
  | cons c cs ih =>
    rw [splitStar,List.splitOnP_cons_eq_ite_modifyHead,← ih]
    cases h : splitStar cs with
    | nil => exact absurd h (split_ne_nil cs)
    | cons => rfl

theorem strip_iff (literal text tail : List Char) :
    stripPrefixChars literal text = some tail ↔ text = literal ++ tail := by
  induction literal generalizing text with
  | nil => simp [stripPrefixChars]
  | cons c cs ih =>
    cases text with
    | nil => simp [stripPrefixChars]
    | cons d ds => by_cases h : c = d <;> simp [stripPrefixChars,h,ih,Ne.symm]

theorem search_sound {literal text tail : List Char} (ok : dropAfterSub literal text = some tail) :
    ∃ gap, text = gap ++ literal ++ tail := by
  induction text with
  | nil => exact ⟨[],(strip_iff ..).mp ok⟩
  | cons c cs ih =>
    rw [dropAfterSub] at ok
    cases first : stripPrefixChars literal (c::cs) with
    | some rest =>
      simp only [first,Option.some.injEq] at ok
      subst rest
      exact ⟨[],(strip_iff ..).mp first⟩
    | none =>
      simp only [first] at ok
      obtain ⟨gap,rfl⟩ := ih ok
      exact ⟨c::gap,rfl⟩

theorem search_earliest (literal gap tail : List Char) :
    ∃ first, dropAfterSub literal (gap ++ literal ++ tail) = some first ∧ tail <:+ first := by
  induction gap with
  | nil =>
    simp only [List.nil_append]
    have strip := (strip_iff literal (literal++tail) tail).mpr rfl
    refine ⟨tail,?_,⟨[],rfl⟩⟩
    generalize literal ++ tail = text at strip ⊢
    cases text <;> simp [dropAfterSub,strip]
  | cons c cs ih =>
    rw [List.cons_append,List.cons_append,dropAfterSub]
    cases strip : stripPrefixChars literal (c :: (cs ++ literal ++ tail)) with
    | none => exact ih
    | some rest =>
      refine ⟨rest,rfl,?_⟩
      have decomp : (c::cs) ++ literal ++ tail = literal ++ rest := (strip_iff ..).mp strip
      have eq := congrArg (List.drop literal.length) decomp
      rw [List.drop_left,List.drop_append_of_le_length (by simp; omega)] at eq
      exact ⟨_,eq⟩

theorem gap_iff (parts : List (List Char)) (text : List Char) :
    matchStarTail parts text = true ↔ Gaps parts text := by
  induction parts generalizing text with
  | nil => simp [matchStarTail,Gaps]
  | cons seg more ih =>
    cases more with
    | nil =>
      simp only [matchStarTail,Gaps,Bool.and_eq_true,decide_eq_true_eq,beq_iff_eq]
      constructor
      · exact fun h => List.suffix_iff_eq_drop.mpr h.2.symm
      · exact fun h => ⟨h.length_le,(List.suffix_iff_eq_drop.mp h).symm⟩
    | cons next rest =>
      simp only [matchStarTail,Gaps]
      constructor
      · cases h : dropAfterSub seg text with
        | none => simp
        | some tail =>
          obtain ⟨gap,eq⟩ := search_sound h
          exact fun m => ⟨gap,tail,eq,(ih tail).mp m⟩
      · rintro ⟨gap,tail,rfl,m⟩
        obtain ⟨first,h,inc⟩ := search_earliest seg gap tail
        rw [h]
        exact (ih first).mpr (gaps_mono _ inc m)

theorem glob_iff (pat text : List Char) : globMatchMulti pat text = true ↔ Glob pat text := by
  unfold Glob globMatchMulti
  rw [← split_eq]
  cases splitStar pat with
  | nil => simp
  | cons literal rest =>
    cases rest with
    | nil => simp
    | cons next parts =>
      simp only [← strip_iff]
      cases stripPrefixChars literal text <;> simp [gap_iff]

theorem tool_iff (pat tool : String) :
    matchesToolPat pat tool = true ↔ Glob pat.toList tool.toList := by
  rw [matchesToolPat,← glob_iff]
  split
  · rename_i h; rw [beq_iff_eq] at h; subst pat
    exact iff_of_true rfl (globMatchMulti_star _)
  · rfl

end AgentGuard.L1.Spec
