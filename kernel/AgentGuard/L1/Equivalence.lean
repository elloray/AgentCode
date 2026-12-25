import AgentGuard.L1.HistoryProofs

namespace AgentGuard.L1.Spec
open AgentGuard.Protocol

private theorem ident (id : Val) :
    (match id with
      | .str s => !s.isEmpty && s.toList.all (fun c => !c.isWhitespace)
      | _ => false) = true ↔
      ∃ s, id = .str s ∧ s ≠ "" ∧ ∀ x ∈ s.toList, ¬x.isWhitespace = true := by
  cases id <;> simp

theorem atom_iff (e : Event) (a : AtomPred) : evalAtom e a = true ↔ Atom e a := by
  cases a with
  | distinct fs =>
    simp only [Atom,evalAtom]
    cases fs.mapM e.getAtomic with
    | none => simp
    | some ids =>
      simp only [Option.some.injEq,exists_eq_left',Bool.and_eq_true, decide_eq_true_eq,
        List.all_eq_true, and_assoc]
      exact and_congr_right (fun _ => and_congr_left fun _ =>
        forall_congr' fun v => forall_congr' fun _ => ident v)
  | eq f | ne f | startsWith f | endsWith f | contains f | «matches» f | inList f
  | gt f | ge f | lt f | le f | existsKey f =>
    simp only [Atom,evalAtom]
    cases e.get f with
    | none => simp
    | some v => cases v <;> simp <;> first
      | exact glob_iff _ _
      | exact String.startsWith_string_iff
      | rw [String.endsWith_eq_endsWith_toSlice, String.Slice.endsWith_string_iff]; simp

theorem truth_iff (e : Event) (p : Pred) : evalPred e p = true ↔ Truth e p := by
  induction p with
  | not p ih =>
    simp only [evalPred, Truth, Bool.not_eq_true']
    exact Bool.eq_false_iff.trans (not_congr ih)
  | _ => simp_all [evalPred,Truth,atom_iff]

theorem applies_iff (p : Pattern) (c : Call) : matchesCall p c = true ↔ Applies p c := by
  simp [matchesCall,Applies,matchesTool,tool_iff,truth_iff]

theorem occurs_iff (p : Pattern) (e : Event) : matchesEvent p e = true ↔ Occurs p e := by
  cases h : p.requireOk <;> simp [matchesEvent,Occurs,matchesTool,tool_iff,truth_iff,h,and_assoc]

theorem selects_eq (p : Pattern) : selects p = matchesEvent p := by
  funext e
  exact Bool.eq_iff_iff.mpr (by simp [selects,occurs_iff])

theorem clears_eq (r : Option Pattern) : clears r = isUnboundInvalid r := by
  funext e
  cases r <;> simp [clears,selects_eq,isUnboundInvalid]

theorem revokes_eq (r : Option Pattern) (b : Binding) (v : Val) :
    revokes r b v = isBoundInvalid r b v := by
  funext e
  cases r with
  | none => rfl
  | some inv =>
    cases m : matchesEvent inv e <;> cases f : b.invalidateField <;>
      simp [revokes,clears_eq,isUnboundInvalid,isBoundInvalid,m,f]

theorem grants_eq (n : Pattern) (b : Binding) (v : Val) :
    grants n b v = isBoundWitness n b v := by
  funext e
  simp only [grants,selects_eq,isBoundWitness]

theorem spends_eq (t : Pattern) (b : Binding) (v : Val) :
    spends t b v = isBoundConsume t b v := by
  funext e
  simp only [spends,selects_eq,isBoundConsume]

theorem destination_eq (steps : List WorkflowTransition) (s : String) (e : Event) :
    destination steps s e = wfStep steps s e := by
  simp only [destination,selects_eq,wfStep]
  split <;> rename_i eq <;> rw [eq] <;> rfl

theorem distinct_values_eq (vs : List Val) : distinctValues vs = vs.foldr insertUnique [] := by
  induction vs with
  | nil => rfl
  | cons v vs ih => unfold distinctValues at *; simp [ih,insertUnique]

private theorem active_eq (give reset : Event → Bool) (f : List Event → Bool)
    (nil : f [] = false) (step : ∀ e h, f (e::h) =
      if reset e then false else if give e then true else f h)
    (h : List Event) : f h = true ↔ Active give reset h := by
  unfold Active
  induction h with
  | nil => simp [nil,recent]
  | cons e h ih =>
    rw [step,recent_cons]
    cases reset e <;> cases hg : give e <;> simp [hg,ih]

private theorem credit_eq (give spend reset : Event → Bool) (f : List Event → Nat)
    (nil : f [] = 0) (step : ∀ e h, f (e::h) =
      if reset e then 0 else
        let n := if give e then f h + 1 else f h
        if spend e then n - 1 else n)
    (h : List Event) : f h = credit give spend reset h := by
  unfold credit
  induction h with
  | nil => exact nil
  | cons e h ih =>
    rw [step,recent_cons,ih]
    cases reset e <;> cases hg : give e <;> cases hs : spend e <;> simp [hg,hs]

private theorem latest_eq (give reset : Event → Bool) (f : List Event → Option Nat)
    (nil : f [] = none) (step : ∀ e h, f (e::h) =
      if reset e then none else if give e then some e.ts else f h)
    (h : List Event) : f h = ((recent reset h).find? give).map Event.ts := by
  induction h with
  | nil => exact nil
  | cons e h ih =>
    rw [step,recent_cons,ih]
    cases reset e <;> cases hg : give e <;> simp [hg]

private theorem fresh_iff (life t now : Nat) :
    isFresh (some life) t now = true ↔ Fresh life now t := by
  simp only [Fresh,isFresh,decide_eq_true_eq]
  omega

private theorem latest_iff (give reset : Event → Bool) (h : List Event) (life now : Nat) :
    (match ((recent reset h).find? give).map Event.ts with
     | some t => isFresh (some life) t now
     | none => false) = true ↔ Latest give reset h life now := by
  unfold Latest
  cases (recent reset h).find? give <;> simp [fresh_iff]

private theorem historyFold {α : Type} (f : List Event → α) (init : α)
    (step : α → Event → α) (nil : f [] = init)
    (cons : ∀ e h, f (e::h) = step (f h) e) (h : List Event) :
    f h = h.foldr (fun e prev => step prev e) init := by
  induction h with
  | nil => exact nil
  | cons e h ih => rw [cons,ih,List.foldr_cons]

private theorem guarded (a b : Bool) : (if !a then true else b) = true ↔ (a = true → b = true) := by
  cases a <;> simp

private theorem timed (xs : List (Val × Nat)) (v : Val) (life now : Nat) :
    xs.any (fun p => p.1 == v && isFresh (some life) p.2 now) = true ↔
    ∃ t, (v,t) ∈ xs ∧ Fresh life now t := by
  simp [List.any_eq_true,Prod.exists,fresh_iff, and_left_comm]

private theorem require_iff (target need : Pattern) (b : Option Binding) (rev : Option Pattern)
    (once : Bool) (ttl : Option Nat) (h : List Event) (c : Call) (id : String) (msg : Option String) :
    check ⟨id, .requireSince target need b rev once ttl, msg⟩ h c = true ↔
    Meaning (.requireSince target need b rev once ttl) h c := by
  simp only [check,Meaning,guarded,applies_iff]
  apply imp_congr_right
  intro _
  cases b with
  | none =>
    simp only [Scoped,Evidence,selects_eq,clears_eq]
    cases ttl with
    | none =>
      cases once
      · exact active_eq _ _ (specSinceFlag need rev) rfl (fun _ _ => rfl) h
      · simp only [↓reduceIte,decide_eq_true_eq]
        rw [credit_eq (matchesEvent need) (matchesEvent target) (isUnboundInvalid rev)
          (specSinceCount target need rev) rfl (fun _ _ => rfl)]
    | some life =>
      cases once
      · simp only [Bool.false_eq_true,↓reduceIte]
        rw [latest_eq (matchesEvent need) (isUnboundInvalid rev)
          (specSinceLatestTs need rev) rfl (fun _ _ => rfl)]
        exact latest_iff _ _ _ _ _
      · simp only [↓reduceIte]
        simp [plain_tokens,fresh_iff]
  | some bind =>
    simp only [Scoped]
    cases ttl <;> cases hv : bind.getTarget c with
    | none => simp
    | some v =>
      cases once
      all_goals simp only [Bool.false_eq_true,↓reduceIte,Option.some.injEq,exists_eq_left',
        Evidence,decide_eq_true_eq,grants_eq,revokes_eq,spends_eq]
      all_goals first
        | exact active_eq _ _ (specSinceBoundFlag need bind rev v) rfl (fun _ _ => rfl) h
        | rw [credit_eq (isBoundWitness need bind v) (isBoundConsume target bind v)
            (isBoundInvalid rev bind v) (specSinceBoundCount target need bind rev v) rfl (fun _ _ => rfl)]
        | rw [latest_eq (isBoundWitness need bind v) (isBoundInvalid rev bind v)
            (specSinceBoundLatestTs need bind rev v) rfl (fun _ _ => rfl)]
          exact latest_iff _ _ _ _ _
        | rw [timed,← keyed_tokens]
          simp only [stamp_mem]


private def period (t : Pattern) (reset : Option Pattern) (h : List Event) :=
  (recent (isUnboundInvalid reset) h).filter (matchesEvent t)

private theorem period_cons (t : Pattern) (r : Option Pattern) (e : Event) (h : List Event) :
    period t r (e::h) =
    if isUnboundInvalid r e then [] else if matchesEvent t e then e :: period t r h else period t r h := by
  unfold period
  rw [recent_cons]
  cases isUnboundInvalid r e <;> simp [List.filter_cons]

private theorem total_eq (t : Pattern) (r : Option Pattern) (h : List Event) :
    specLimitTotal t r h = (period t r h).length := by
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specLimitTotal,period_cons,ih]
    cases isUnboundInvalid r e <;> cases matchesEvent t e <;> simp

private theorem per_eq (t : Pattern) (r : Option Pattern) (h : List Event) (k : String) (v : Val) :
    specLimitTotalPer t k r v h =
      ((period t r h).filter fun e => e.call.args.lookup k == some v).length := by
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specLimitTotalPer,period_cons,ih]
    cases isUnboundInvalid r e <;> cases matchesEvent t e <;>
      simp [List.filter_cons] <;> split <;> simp_all

private theorem sum_eq (t : Pattern) (r : Option Pattern) (h : List Event) (k : String) :
    specLimitSum t k r h = ((period t r h).map (amount k)).sum := by
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specLimitSum,period_cons,ih]
    cases isUnboundInvalid r e <;> cases matchesEvent t e <;> simp [amount,Nat.add_comm]

private theorem sumPer_eq (t : Pattern) (r : Option Pattern) (h : List Event) (k sk : String) (v : Val) :
    specLimitSumPer t k sk r v h =
      (((period t r h).filter fun e => e.call.args.lookup sk == some v).map (amount k)).sum := by
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specLimitSumPer,period_cons,ih]
    cases isUnboundInvalid r e <;> cases matchesEvent t e <;>
      simp [List.filter_cons] <;> split <;> simp_all [amount,Nat.add_comm]

private theorem distinct_eq (t : Pattern) (r : Option Pattern) (h : List Event) (k : String) :
    specLimitDistinct t k r h = (values (period t r h) k).foldr insertUnique [] := by
  unfold values
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specLimitDistinct,period_cons,ih]
    cases isUnboundInvalid r e <;> cases matchesEvent t e <;> cases he : e.call.args.lookup k <;> simp [he]

private theorem streak_eq (t : Pattern) (r : Option Pattern) (h : List Event) (k : String) :
    specLimitStreak t k r h =
      (values (period t r h) k).foldr (fun v p => nextStreakVal p v) (none,0) := by
  unfold values
  induction h with
  | nil => rfl
  | cons e h ih =>
    rw [specLimitStreak,period_cons,ih]
    cases isUnboundInvalid r e <;> cases matchesEvent t e <;> cases he : e.call.args.lookup k <;> simp [he]

private theorem limit_iff (t : Pattern) (n : Nat) (m : LimitMode) (r : Option Pattern)
    (h : List Event) (c : Call) (id : String) (msg : Option String) :
    check ⟨id, .limit t n m r,msg⟩ h c = true ↔ Meaning (.limit t n m r) h c := by
  simp only [check,Meaning,guarded,applies_iff]
  apply imp_congr_right
  intro _
  simp only [selects_eq,clears_eq]
  cases m with
  | total => simp [Within,total_eq,period]
  | totalPer k => cases hv : c.args.lookup k <;> simp [Within,hv,per_eq,period]
  | distinctBy k => cases hv : c.args.lookup k <;> simp [Within,hv,distinct_eq,period,distinct_values_eq]
  | consecutiveSame k =>
    simp only [streak_eq]
    cases hv : c.args.lookup k with
    | none => simp [Within,hv]
    | some v =>
      let xs := values (period t r h) k
      have head := streak_head xs
      by_cases a : xs.head? = some v
      · have len := streak_length xs v a
        simp only [xs,currentStreak,period] at a head len
        simp [Within,hv,period,head,a,len]
      · simp only [xs,currentStreak,period] at a head
        simp [Within,hv,period,head,a]
  | sumOf k => cases ha : callNumNat c k <;> simp [Within,ha,sum_eq,period]
  | sumOfPer k sk => cases ha : callNumNat c k <;> cases hs : c.args.lookup sk <;> simp [Within,ha,hs,sumPer_eq,period]

private theorem negated (b : Bool) : (!b) = true ↔ ¬ (b = true) := by cases b <;> simp

/-- All six constructors, all histories (including invalid input histories). -/
theorem check_iff_meaning (r : Rule) (h : List Event) (c : Call) :
    check r h c = true ↔ Meaning r.kind h c := by
  obtain ⟨id,k,msg⟩ := r
  cases k with
  | requireSince => exact require_iff _ _ _ _ _ _ _ _ _ _
  | limit => exact limit_iff _ _ _ _ _ _ _ _
  | deny => simp only [check,Meaning,negated,applies_iff]
  | forbidAfter trigger target clear b =>
    simp only [check,Meaning,guarded,applies_iff]
    apply imp_congr_right
    intro _
    cases b with
    | none =>
      simp only [Scoped,negated,selects_eq,clears_eq]
      apply not_congr
      exact active_eq _ _ (specForbidActive trigger clear) rfl (fun e h => by cases clear <;> simp [specForbidActive,isUnboundInvalid]) h
    | some bind =>
      simp only [Scoped]
      cases hv : bind.getTarget c with
      | none => simp
      | some v =>
        simp only [Option.some.injEq,exists_eq_left',negated,grants_eq,revokes_eq]
        exact not_congr (active_eq _ _ (specForbidBoundActive trigger bind clear v) rfl (fun _ _ => rfl) h)
  | workflow init steps forbidden =>
    simp only [check,Meaning,negated,List.any_eq_true,Bool.and_eq_true,Bool.or_eq_true,beq_iff_eq,
      applies_iff,destination_eq,historyFold (specWfState init steps) init (wfStep steps) rfl (fun _ _ => rfl)]
    simp [not_and]
  | obligate trigger fulfill gate b =>
    simp only [check,Meaning,guarded,applies_iff]
    apply imp_congr_right
    intro _
    cases b with
    | none =>
      simp only [negated,selects_eq]
      exact not_congr (active_eq _ _ (specObligatePending trigger fulfill) rfl (fun _ _ => rfl) h)
    | some bind =>
      simp only [grants_eq,revokes_eq,no_pending]

theorem allowed_iff_meaning (rs : List Rule) (h : List Event) (c : Call) :
    allowed rs h c = true ↔ Permitted rs h c := by
  simp only [allowed,List.all_eq_true,check_iff_meaning,Permitted]

theorem fast_iff_meaning (rs : List Rule) (h : List Event) (c : Call) :
    checkFast rs (replayFast rs h) c = true ↔ Permitted rs h c := by
  rw [checkFast_eq_allowed,allowed_iff_meaning]

end AgentGuard.L1.Spec
