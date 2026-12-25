import AgentGuard.Protocol

/-! Binding safety. The protocol preserves scalars for one-field keys, so
injectivity must be stated at *fixed arity*. Establish that arity from the
policy, including invalidation keys, before comparing values. -/
namespace AgentGuard.L1.Keys
open AgentGuard.Protocol

private theorem numeric_injective {a b : Nat} (eq : Nat.toDigits 10 a = Nat.toDigits 10 b) :
    a = b := by
  have congr := congrArg (fun ds => Nat.ofDigitChars 10 ds 0) eq
  simpa only [Nat.ofDigitChars_ten_toDigits] using congr

private theorem excludes_digit {c : Char} (no : c.isDigit = false) (n : Nat) :
    c ∉ Nat.toDigits 10 n := by
  intro mem
  have := Nat.isDigit_of_mem_toDigits (by decide) (by decide) mem
  rw [no] at this
  contradiction

private theorem int_injective {i j : Int} (eq : i.repr.toList = j.repr.toList) : i = j := by
  have neg (n : Nat) := excludes_digit (c:='-') (by decide) n
  by_cases a : 0 ≤ i <;> by_cases b : 0 ≤ j <;>
    simp [Int.repr_eq_ite,a,b,Nat.toList_repr,show "-".toList = ['-'] by rfl] at eq
  · have := numeric_injective eq; omega
  · apply False.elim (neg i.toNat _); rw [eq]; simp
  · apply False.elim (neg j.toNat _); rw [← eq]; simp
  · have := numeric_injective eq; omega

private theorem comma_free (i : Int) : ',' ∉ i.repr.toList := by
  have clean (n : Nat) := excludes_digit (c:=',') (by decide) n
  by_cases sign : 0 ≤ i <;> simp [Int.repr_eq_ite,sign,Nat.toList_repr,clean,
    show "-".toList = ['-'] by rfl]

private theorem boundary {a b xs ys : List Char} {c : Char}
    (l : c ∉ a) (r : c ∉ b) (eq : a ++ c :: xs = b ++ c :: ys) :
    a = b ∧ xs = ys := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => simp_all
    | cons h t => simp_all
  | cons h t ih =>
    cases b with
    | nil =>
      have same : h = c := (List.cons.inj eq).1
      exact absurd (List.mem_cons.mpr (.inl same.symm)) l
    | cons k u =>
      simp only [List.mem_cons,not_or,List.cons_append,List.cons.injEq] at l r eq
      obtain ⟨rfl,same⟩ := eq
      obtain ⟨rfl,tail⟩ := ih l.2 r.2 same
      exact ⟨rfl,tail⟩

private theorem string_form (s : String) :
    (encodeValTag (.str s)).toList = 's'::':'::(Nat.toDigits 10 s.length ++ ':'::s.toList) := by
  change ("s:" ++ toString s.length ++ ":" ++ s).toList = _
  simp only [String.toList_append,Nat.toString_eq_repr,Nat.toList_repr,List.append_assoc]
  rfl

private theorem number_form (i : Int) :
    (encodeValTag (.num i)).toList = 'n'::':'::i.repr.toList := by
  change ("n:" ++ i.repr).toList = _
  rw [String.toList_append]
  rfl

private theorem bool_form (b : Bool) :
    (encodeValTag (.bool b)).toList = ['b',':',if b then '1' else '0'] := by
  cases b <;> rfl

theorem tag_prefix {v w : Val} {xs ys : List Char}
    (eq : (encodeValTag v).toList ++ ',' :: xs = (encodeValTag w).toList ++ ',' :: ys) :
    v = w ∧ xs = ys := by
  cases v <;> cases w <;>
    simp [string_form,number_form,bool_form,List.append_assoc] at eq
  case str.str s t =>
    have clean (n : Nat) := excludes_digit (c:=':') (by decide) n
    obtain ⟨digits,body⟩ := boundary (clean _) (clean _) eq
    have size : s.toList.length = t.toList.length := by simpa only [String.length_toList] using numeric_injective digits
    obtain ⟨same,tail⟩ := List.append_inj body size
    exact ⟨congrArg Val.str (String.toList_inj.mp same),(List.cons.inj tail).2⟩
  case num.num i j =>
    obtain ⟨digits,rest⟩ := boundary (comma_free _) (comma_free _) eq
    exact ⟨congrArg Val.num (int_injective digits),rest⟩
  case bool.bool a b => cases a <;> cases b <;> simp_all

private def fields (vs : List Val) := String.intercalate "," (vs.map encodeValTag)

theorem fields_injective {xs ys : List Val} (size : xs.length = ys.length)
    (eq : fields xs = fields ys) : xs = ys := by
  induction xs generalizing ys with
  | nil => exact (List.length_eq_zero_iff.mp size.symm).symm
  | cons v xs ih =>
    cases ys with
    | nil => contradiction
    | cons w ys =>
      have len := Nat.succ.inj size
      cases xs with
      | nil =>
        have : ys = [] := by simpa using len.symm
        subst ys
        simp [fields] at eq
        have h : (encodeValTag v).toList ++ [','] = (encodeValTag w).toList ++ [','] := by rw [eq]
        exact congrArg (fun a => [a]) (tag_prefix h).1
      | cons x xs =>
        cases ys with
        | nil => contradiction
        | cons y ys =>
          have body := congrArg String.toList eq
          simp only [fields,List.map_cons,String.intercalate_cons_cons,String.toList_append,
            List.append_assoc,show ",".toList = [','] by rfl,List.cons_append,List.nil_append] at body
          obtain ⟨rfl,tail⟩ := tag_prefix body
          exact congrArg (List.cons v) (ih len (String.toList_inj.mp tail))

theorem composite_injective {xs ys : List Val} (size : xs.length = ys.length) :
    encodeCompositeVal xs = encodeCompositeVal ys ↔ xs = ys := by
  refine ⟨?_,fun h => h ▸ rfl⟩
  intro eq
  have body : fields xs = fields ys → xs = ys := fields_injective size
  match xs,ys with
  | [],_ => exact (List.length_eq_zero_iff.mp size.symm).symm
  | _,[] => simp_all
  | [_],[_] => simp_all [encodeCompositeVal]
  | [_],_ :: _ :: _ | _ :: _ :: _,[_] => simp at size
  | _ :: _ :: _,_ :: _ :: _ =>
    apply body
    simpa [encodeCompositeVal,fields] using eq

def components : Field → List AtomicField
  | .arg k => [.arg k]
  | .out k => [.out k]
  | .composite fs => fs

def targets (b : Binding) : List String :=
  if b.targetFields.isEmpty then [b.targetArg] else b.targetFields

def valid (b : Binding) (usesTarget : Bool) : Bool :=
  let width := (components b.earlierField).length
  0 < width && (!usesTarget || width == (targets b).length) &&
    b.invalidateField.all (fun f => width == (components f).length)

def aligned : RuleKind → Bool
  | .requireSince _ _ (some b) _ _ _ | .forbidAfter _ _ _ (some b) => valid b true
  | .obligate _ _ _ (some b) => valid b false
  | _ => true

private theorem mapped_length {α : Type} (f : α → Option Val) (xs : List α) {vs}
    (ok : xs.mapM f = some vs) : vs.length = xs.length := by
  induction xs generalizing vs with
  | nil => simp at ok; subst vs; rfl
  | cons x xs ih =>
    cases a : f x <;> cases b : xs.mapM f <;> simp [List.mapM_cons,a,b] at ok
    subst vs
    exact congrArg Nat.succ (ih b)

theorem projection (e : Event) (f : Field) :
    e.get f = ((components f).mapM e.getAtomic).map encodeCompositeVal := by
  cases f with
  | arg k => cases h : e.call.args.lookup k <;> simp [Event.get,components,List.mapM_cons,Event.getAtomic,h,encodeCompositeVal]
  | out k => cases h : e.out.lookup k <;> simp [Event.get,components,List.mapM_cons,Event.getAtomic,h,encodeCompositeVal]
  | composite => rfl

theorem call_projection (b : Binding) (c : Call) :
    b.getTarget c = ((targets b).mapM (fun k => c.args.lookup k)).map encodeCompositeVal := by
  cases h : b.targetFields with
  | nil => cases x : c.args.lookup b.targetArg <;> simp [Binding.getTarget,targets,h,x,List.mapM_cons,encodeCompositeVal]
  | cons => simp [Binding.getTarget,targets,h]

theorem same_values {α β : Type} {xs : List α} {ys : List β} (size : xs.length = ys.length)
    {f : α → Option Val} {g : β → Option Val} {v}
    (left : (xs.mapM f).map encodeCompositeVal = some v)
    (right : (ys.mapM g).map encodeCompositeVal = some v) :
    ∃ vs, xs.mapM f = some vs ∧ ys.mapM g = some vs := by
  obtain ⟨a,ma,va⟩ := Option.map_eq_some_iff.mp left
  obtain ⟨b,mb,vb⟩ := Option.map_eq_some_iff.mp right
  have len := (mapped_length f xs ma).trans (size.trans (mapped_length g ys mb).symm)
  obtain rfl := (composite_injective len).mp (va.trans vb.symm)
  exact ⟨a,ma,mb⟩

/-- An equal encoded key proves equality of the ordered component values,
including their types. Delimiters in user strings are harmless. -/
theorem witness_components {b : Binding} (ok : valid b true = true) {e : Event} {c : Call} {v}
    (before : e.get b.earlierField = some v) (target : b.getTarget c = some v) :
    ∃ vs, (components b.earlierField).mapM e.getAtomic = some vs ∧
      (targets b).mapM (fun k => c.args.lookup k) = some vs := by
  simp only [valid,Bool.and_eq_true,Bool.not_true,Bool.false_or,beq_iff_eq] at ok
  rw [projection] at before
  rw [call_projection] at target
  exact same_values ok.1.2 before target

theorem invalidation_components {b : Binding} {uses} (ok : valid b uses = true)
    {f : Field} (field : b.invalidateField = some f) {e e' : Event} {v}
    (before : e.get b.earlierField = some v) (revoked : e'.get f = some v) :
    ∃ vs, (components b.earlierField).mapM e.getAtomic = some vs ∧
      (components f).mapM e'.getAtomic = some vs := by
  simp [valid,field] at ok
  rw [projection] at before revoked
  exact same_values ok.2 before revoked

/-- A scalar can literally spell a composite encoding. Refusing mixed-width
bindings is a necessary precondition, not an unconditional injectivity claim. -/
theorem mixed_width_rejected :
    let b : Binding := {earlierField := .arg "asString", targetArg := "x", targetFields := ["x","y"]}
    encodeCompositeVal [.str "⟨b:0,b:1⟩"] = encodeCompositeVal [.bool false,.bool true] ∧
    valid b true = false := by decide +kernel

end AgentGuard.L1.Keys
