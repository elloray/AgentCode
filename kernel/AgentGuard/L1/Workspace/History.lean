import AgentGuard.L1.Workspace.Boundaries

namespace AgentGuard.L1

/-! 独立的历史条件。Since 使用历史分解，Surplus 使用后缀中两个计数的比较。
  两个定义都不引用内核的判定器或状态机。列表头是最近的事件。 -/
open AgentGuard.Protocol
namespace Project

def Since (good bad : Event → Prop) (h : List Event) : Prop :=
  ∃ recent e old, h = recent ++ e :: old ∧ good e ∧ ∀ x ∈ e :: recent, ¬ bad x

def Surplus (give use : Event → Bool) (n : Nat) (h : List Event) : Prop :=
  ∃ recent old, h = recent ++ old ∧ n + recent.countP use < recent.countP give

theorem since_nil (good bad : Event → Prop) : ¬Since good bad [] := by
  rintro ⟨pre,e,post,h,_⟩
  cases pre <;> simp at h

theorem since_cons (good bad : Event → Prop) (e : Event) (h : List Event) :
    Since good bad (e :: h) ↔ ¬ bad e ∧ (good e ∨ Since good bad h) := by
  constructor
  · rintro ⟨pre, w, post, eq, ok, clean⟩
    cases pre with
    | nil =>
      simp only [List.nil_append, List.cons.injEq] at eq
      obtain ⟨rfl,rfl⟩ := eq
      exact ⟨clean _ List.mem_cons_self, .inl ok⟩
    | cons hd tl =>
      simp only [List.cons_append, List.cons.injEq] at eq
      obtain ⟨rfl,rfl⟩ := eq
      refine ⟨clean _ (by simp), .inr ⟨tl, w, post, rfl, ok, ?_⟩⟩
      intro x hx
      exact clean x (by simp only [List.mem_cons] at hx ⊢; exact hx.imp_right Or.inr)
  · rintro ⟨safe, now | past⟩
    · exact ⟨[], e, h, rfl, now, by simpa using safe⟩
    · obtain ⟨pre, w, post, eq, ok, clean⟩ := past
      refine ⟨e :: pre, w, post, by rw [eq]; rfl, ok, ?_⟩
      intro x hx
      simp only [List.mem_cons] at hx
      rcases hx with rfl | rfl | hx
      · exact clean _ List.mem_cons_self
      · exact safe
      · exact clean _ (List.mem_cons_of_mem _ hx)

/-- 多种递归实现共用的独立规范。 -/
theorem since_spec {good bad : Event → Prop} {flag : List Event → Bool}
    (init : flag [] = false)
    (step : ∀ e h, flag (e :: h) = true ↔ ¬ bad e ∧ (good e ∨ flag h = true))
    (h : List Event) : flag h = true ↔ Since good bad h := by
  induction h with
  | nil => simp [init, since_nil]
  | cons e h ih => rw [step, since_cons, ih]

theorem surplus_nil (give use : Event → Bool) (n : Nat) : ¬Surplus give use n [] := by
  rintro ⟨pre, post, eq, lt⟩
  cases pre <;> simp_all

theorem surplus_cons (give use : Event → Bool) (e : Event) (h : List Event) (n : Nat) :
    Surplus give use n (e :: h) ↔
      ∃ recent old, h = recent ++ old ∧
        n + recent.countP use + (if use e then 1 else 0) <
          recent.countP give + (if give e then 1 else 0) := by
  constructor
  · rintro ⟨pre,post,eq,lt⟩
    cases pre with
    | nil => simp at lt
    | cons hd tl =>
      simp only [List.cons_append, List.cons.injEq] at eq
      obtain ⟨rfl,rfl⟩ := eq
      exact ⟨tl,post,rfl,by simpa only [List.countP_cons, Nat.add_assoc] using lt⟩
  · rintro ⟨pre,post,eq,lt⟩
    exact ⟨e :: pre,post,by rw [eq]; rfl,by simpa only [List.countP_cons, Nat.add_assoc] using lt⟩

/-- 允许消费一次，等价于存在一个以当前时刻结束的区间，其中发放数大于消费数。
    对包括未获准事件在内的任意历史成立，不需要事先假定不会透支。 -/
theorem surplus_spec {give use : Event → Bool} {credit : List Event → Nat}
    (init : credit [] = 0)
    (step : ∀ e h, credit (e :: h) =
      credit h + (if give e then 1 else 0) - (if use e then 1 else 0))
    (h : List Event) (n : Nat) : n < credit h ↔ Surplus give use n h := by
  induction h generalizing n with
  | nil => simp [init, surplus_nil]
  | cons e h ih =>
    rw [step, surplus_cons]
    let add := if give e then 1 else 0
    let spent := if use e then 1 else 0
    change n < credit h + add - spent ↔
      ∃ pre post, h = pre ++ post ∧ n + pre.countP use + spent < pre.countP give + add
    by_cases small : n + spent < add
    · constructor
      · intro _
        exact ⟨[], h, rfl, by simpa using small⟩
      · intro _; omega
    · rw [show (n < credit h + add - spent) ↔ (n + spent - add < credit h) by omega, ih]
      unfold Surplus
      apply exists_congr
      intro pre
      apply exists_congr
      intro post
      apply and_congr_right
      intro _
      omega

end Project

end AgentGuard.L1
