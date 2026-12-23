/-!
# 通用形式化规范内核 (`Protocol.lean`)

从第一性原理构建领域无关的 Agent 行为规范校验引擎（支持 Coding / 浏览器 / 办公 / 任意 MCP/WorkAgent）：

1. **统一事件模型**：`Call { tool, args }` 与 `Event { call, ok, out }`（含受信任宿主信号 `$host:<name>`）。
2. **最小完备的 5 类通用规则代数（Rule Algebra）**：
   - `requireSince`：带生命周期/失效与可选单次消费的前置依赖（Past-LTL `Since` + 参数/返回值绑定）
   - `forbidAfter`：因果禁忌 / 泛化污点隔离（支持受信任事件解除）
   - `workflow`：用户自定义多阶段有限状态机（SOP Automaton）
   - `limit`：泛化基数上限（总次数 / 按参数去重破坏半径 / 连续同目标抗循环熔断）
   - `deny`：无条件参数不变式护栏
3. **组合谓词（Matcher）**：支持 `eq`/`ne`/`startsWith`/`endsWith`/`contains`/`inList`/`gt`/`ge`/`lt`/`le`/`exists`
   以及 `and`/`or`/`not` 布尔组合。
4. **双层证明架构（零 `sorry`）**：
   - **规范层（History Spec）**：定义在全量日志上的数学语义 `Satisfies`、`check`、`allowed`、`Run`，
     证明 `check_iff`、`allowed_iff`、`explain_nil_iff`、`run_sound` 及各原语专项定理；
   - **高速层（O(1) Incremental `FastState`）**：每条规则维护独立增量摘要 `RuleState`，
     证明 **`checkFast_eq_allowed`**（增量实现与全量日志规范 100% 判决等价），
     并直接生成“状态感知纠错提示”与“抗上下文压缩状态摘要”。
5. **静态规则审计（`auditRules`）**：在加载时检查空/重复 ID、死锁、过宽拦截与未定义工作流状态。

本文件只依赖 Lean `Init`。
-/

namespace AgentGuard.Protocol

/-! ## 1. 统一事件与组合谓词模型 -/

/-- 参数或返回值中的标量值。 -/
inductive Val where
  | str (s : String)
  | num (n : Int)
  | bool (b : Bool)
  deriving DecidableEq, Repr

def Val.render : Val → String
  | .str s => s
  | .num n => toString n
  | .bool b => if b then "true" else "false"

abbrev Fields := List (String × Val)

/-- 模型发起的工具调用（调用前可见）。 -/
structure Call where
  tool : String
  args : Fields
  deriving DecidableEq, Repr

/-- 已执行完毕并提交进日志的事件（`ok = false` 表示执行失败）。 -/
structure Event where
  call : Call
  ok   : Bool
  out  : Fields
  deriving DecidableEq, Repr

/-- 引用调用参数或执行返回值字段。 -/
inductive Field where
  | arg (key : String)
  | out (key : String)
  deriving DecidableEq, Repr

def Field.render : Field → String
  | .arg k => s!"argument '{k}'"
  | .out k => s!"result field '{k}'"

def Event.get (e : Event) : Field → Option Val
  | .arg k => e.call.args.lookup k
  | .out k => e.out.lookup k

def Call.asEvent (c : Call) : Event :=
  { call := c, ok := true, out := [] }

/-- 原子字段谓词。 -/
inductive AtomPred where
  | eq (field : Field) (val : Val)
  | ne (field : Field) (val : Val)
  | startsWith (field : Field) (pre : String)
  | endsWith (field : Field) (suf : String)
  | contains (field : Field) (sub : String)
  | inList (field : Field) (vals : List Val)
  | gt (field : Field) (n : Int)
  | ge (field : Field) (n : Int)
  | lt (field : Field) (n : Int)
  | le (field : Field) (n : Int)
  | existsKey (field : Field)
  deriving DecidableEq, Repr

/-- 布尔组合谓词。 -/
inductive Pred where
  | tt
  | atom (p : AtomPred)
  | and (a b : Pred)
  | or (a b : Pred)
  | not (a : Pred)
  deriving DecidableEq, Repr

def evalAtom (e : Event) : AtomPred → Bool
  | .eq f v => e.get f == some v
  | .ne f v =>
    match e.get f with
    | some x => x != v
    | none => false
  | .startsWith f pre =>
    match e.get f with
    | some (.str s) => s.startsWith pre
    | _ => false
  | .endsWith f suf =>
    match e.get f with
    | some (.str s) => s.endsWith suf
    | _ => false
  | .contains f sub =>
    match e.get f with
    | some (.str s) => (s.splitOn sub).length > 1
    | _ => false
  | .inList f vals =>
    match e.get f with
    | some x => vals.contains x
    | none => false
  | .gt f n =>
    match e.get f with
    | some (.num x) => x > n
    | _ => false
  | .ge f n =>
    match e.get f with
    | some (.num x) => x >= n
    | _ => false
  | .lt f n =>
    match e.get f with
    | some (.num x) => x < n
    | _ => false
  | .le f n =>
    match e.get f with
    | some (.num x) => x <= n
    | _ => false
  | .existsKey f => (e.get f).isSome

def evalPred (e : Event) : Pred → Bool
  | .tt => true
  | .atom a => evalAtom e a
  | .and a b => evalPred e a && evalPred e b
  | .or a b => evalPred e a || evalPred e b
  | .not a => !evalPred e a

/-- 事件/调用匹配模式。`tools = []` 表示匹配任意工具（`*`）。
    `requireOk = true`（默认）时仅匹配执行成功的事件。
    `failClosedOnMissing = true` 用于作用域检查：若 `pred` 引用的参数缺失时保守按命中处理。 -/
structure Pattern where
  tools     : List String := []
  pred      : Pred := .tt
  requireOk : Bool := true
  deriving DecidableEq, Repr

def matchesTool (tools : List String) (tool : String) : Bool :=
  tools.isEmpty || tools.contains tool

def matchesEvent (pat : Pattern) (e : Event) : Bool :=
  (!pat.requireOk || e.ok) && matchesTool pat.tools e.call.tool && evalPred e pat.pred

def matchesCall (pat : Pattern) (c : Call) : Bool :=
  matchesTool pat.tools c.tool && evalPred c.asEvent pat.pred

/-! ## 2. 五类通用规则代数 (Universal Rule Algebra) -/

/-- 参数/返回值绑定：把前置事件的 `earlierField` 与目标调用的参数 `targetArg` 绑定为同一值。
    若配置了 `invalidatedBy`，`invalidateField` 指定失效事件里提取绑定值的字段（留空则按全局失效）。 -/
structure Binding where
  earlierField    : Field
  targetArg       : String
  invalidateField : Option Field := none
  deriving DecidableEq, Repr

/-- `limit` 规则的计数模式。 -/
inductive LimitMode where
  | total
  | distinctBy (argKey : String)
  | consecutiveSame (argKey : String)
  deriving DecidableEq, Repr

/-- 工作流状态转移：在 `fromState`（或 `"*"` 任意状态）遇到匹配 `onEvent` 的成功事件后转入 `toState`。 -/
structure WorkflowTransition where
  fromState : String
  onEvent   : Pattern
  toState   : String
  deriving DecidableEq, Repr

/-- 通用规则的 5 种正交语义原语。 -/
inductive RuleKind where
  /-- 1. 带失效与可选单次消费的前置依赖（Past-LTL Since + Binding）。 -/
  | requireSince
      (target        : Pattern)
      (need          : Pattern)
      (bind          : Option Binding := none)
      (invalidatedBy : Option Pattern := none)
      (consumeOnce   : Bool := false)
  /-- 2. 因果禁忌 / 泛化污点隔离（`trigger` 发生后禁止 `forbidden`，直到 `clearedBy`）。 -/
  | forbidAfter
      (trigger   : Pattern)
      (forbidden : Pattern)
      (clearedBy : Option Pattern := none)
  /-- 3. 用户自定义多阶段工作流状态机。 -/
  | workflow
      (initial       : String)
      (transitions   : List WorkflowTransition)
      (forbidInState : List (String × Pattern))
  /-- 4. 泛化基数与抗循环熔断上限（可按 `resetBy` 重置）。 -/
  | limit
      (target   : Pattern)
      (maxCount : Nat)
      (mode     : LimitMode)
      (resetBy  : Option Pattern := none)
  /-- 5. 无条件参数不变式护栏。 -/
  | deny (target : Pattern)
  deriving DecidableEq, Repr

structure Rule where
  id      : String
  kind    : RuleKind
  message : Option String := none
  deriving DecidableEq, Repr

/-! ## 3. 参考语义规范（基于全量日志 `hist`，最新事件在表头） -/

/-- 在列表开头去重插入一个元素。 -/
def insertUnique [BEq α] (x : α) (xs : List α) : List α :=
  if xs.contains x then xs else x :: xs

/-- 移除列表中所有等于 `x` 的元素。 -/
def removeAll [BEq α] (x : α) (xs : List α) : List α :=
  xs.filter (fun y => y != x)

/-- 从列表中消费至多一个等于 `x` 的元素。 -/
def removeOne [BEq α] (x : α) : List α → List α
  | [] => []
  | y :: ys => if y == x then ys else y :: removeOne x ys

def countEq [BEq α] (x : α) : List α → Nat
  | [] => 0
  | y :: ys => (if y == x then 1 else 0) + countEq x ys

/-- 辅助：判断事件 `e` 是否使 `requireSince` 在无绑定模式下失效。 -/
def isUnboundInvalid (invOpt : Option Pattern) (e : Event) : Bool :=
  match invOpt with
  | none => false
  | some inv => matchesEvent inv e

/-- 辅助：判断事件 `e` 是否使某个绑定值 `v` 失效。 -/
def isBoundInvalid (invOpt : Option Pattern) (b : Binding) (v : Val) (e : Event) : Bool :=
  match invOpt with
  | none => false
  | some inv =>
    if !matchesEvent inv e then false
    else
      match b.invalidateField with
      | none => true
      | some f => e.get f == some v

/-- 辅助：事件 `e` 是否为某个绑定值 `v` 提供合格前置证据（必然要求 `matchesEvent need e`）。 -/
def isBoundWitness (need : Pattern) (b : Binding) (v : Val) (e : Event) : Bool :=
  matchesEvent need e && e.get b.earlierField == some v

/-- 辅助：事件 `e` 是否消费了某个绑定值 `v` 的一次单次额度。 -/
def isBoundConsume (target : Pattern) (b : Binding) (v : Val) (e : Event) : Bool :=
  matchesEvent target e && e.call.args.lookup b.targetArg == some v

/-- 规范语义 1a：无绑定、非消费 `requireSince`（Past-LTL `Since`）。 -/
def specSinceFlag (need : Pattern) (invOpt : Option Pattern) : List Event → Bool
  | [] => false
  | e :: older =>
    if isUnboundInvalid invOpt e then false
    else if matchesEvent need e then true
    else specSinceFlag need invOpt older

/-- 规范语义 1b：无绑定、单次消费 `requireSince`（可用余额）。 -/
def specSinceCount (target need : Pattern) (invOpt : Option Pattern) : List Event → Nat
  | [] => 0
  | e :: older =>
    if isUnboundInvalid invOpt e then 0
    else
      let prev := specSinceCount target need invOpt older
      let added := if matchesEvent need e then prev + 1 else prev
      if matchesEvent target e then added - 1 else added

/-- 规范语义 1c：带绑定、非消费 `requireSince`（值 `v` 自上次失效后是否有效）。 -/
def specSinceBoundFlag (need : Pattern) (b : Binding) (invOpt : Option Pattern) (v : Val) :
    List Event → Bool
  | [] => false
  | e :: older =>
    if isBoundInvalid invOpt b v e then false
    else if isBoundWitness need b v e then true
    else specSinceBoundFlag need b invOpt v older

/-- 规范语义 1d：带绑定、单次消费 `requireSince`（值 `v` 当前剩余可用次数）。 -/
def specSinceBoundCount (target need : Pattern) (b : Binding) (invOpt : Option Pattern) (v : Val) :
    List Event → Nat
  | [] => 0
  | e :: older =>
    if isBoundInvalid invOpt b v e then 0
    else
      let prev := specSinceBoundCount target need b invOpt v older
      let added := if isBoundWitness need b v e then prev + 1 else prev
      if isBoundConsume target b v e then added - 1 else added

/-- 规范语义 2：`forbidAfter` 禁忌当前是否处于激活态。 -/
def specForbidActive (trigger : Pattern) (clearedBy : Option Pattern) : List Event → Bool
  | [] => false
  | e :: older =>
    match clearedBy with
    | some cl =>
      if matchesEvent cl e then false
      else if matchesEvent trigger e then true
      else specForbidActive trigger clearedBy older
    | none =>
      if matchesEvent trigger e then true
      else specForbidActive trigger none older

/-- 规范语义 3：工作流单步状态转移。 -/
def wfStep (transitions : List WorkflowTransition) (cur : String) (e : Event) : String :=
  match transitions.find? (fun t => (t.fromState == "*" || t.fromState == cur) && matchesEvent t.onEvent e) with
  | some t => t.toState
  | none => cur

/-- 工作流在历史 `hist` 之后所处的当前状态。 -/
def specWfState (initial : String) (transitions : List WorkflowTransition) : List Event → String
  | [] => initial
  | e :: older => wfStep transitions (specWfState initial transitions older) e

/-- 规范语义 4a：`limit` 总次数计数。 -/
def specLimitTotal (target : Pattern) (resetBy : Option Pattern) : List Event → Nat
  | [] => 0
  | e :: older =>
    if isUnboundInvalid resetBy e then 0
    else specLimitTotal target resetBy older + (if matchesEvent target e then 1 else 0)

/-- 规范语义 4b：`limit` 按参数去重集合。 -/
def specLimitDistinct (target : Pattern) (argKey : String) (resetBy : Option Pattern) :
    List Event → List Val
  | [] => []
  | e :: older =>
    if isUnboundInvalid resetBy e then []
    else
      let prev := specLimitDistinct target argKey resetBy older
      if matchesEvent target e then
        match e.call.args.lookup argKey with
        | some v => insertUnique v prev
        | none => prev
      else prev

/-- 规范语义 4c：`limit` 连续同目标计数。 -/
def nextStreakVal (cur : Option Val × Nat) (v : Val) : Option Val × Nat :=
  if cur.1 == some v then (some v, cur.2 + 1) else (some v, 1)

def specLimitStreak (target : Pattern) (argKey : String) (resetBy : Option Pattern) :
    List Event → Option Val × Nat
  | [] => (none, 0)
  | e :: older =>
    if isUnboundInvalid resetBy e then (none, 0)
    else
      let prev := specLimitStreak target argKey resetBy older
      if matchesEvent target e then
        match e.call.args.lookup argKey with
        | some v => nextStreakVal prev v
        | none => prev
      else prev

/-- 单条规则的参考检查器（全量日志规范）。 -/
def check (r : Rule) (hist : List Event) (c : Call) : Bool :=
  match r.kind with
  | .requireSince target need bindOpt invOpt consumeOnce =>
    if !matchesCall target c then true
    else
      match bindOpt with
      | none =>
        if consumeOnce then specSinceCount target need invOpt hist > 0
        else specSinceFlag need invOpt hist
      | some b =>
        match c.args.lookup b.targetArg with
        | none => false
        | some v =>
          if consumeOnce then specSinceBoundCount target need b invOpt v hist > 0
          else specSinceBoundFlag need b invOpt v hist
  | .forbidAfter trigger forbidden clearedBy =>
    if !matchesCall forbidden c then true
    else !specForbidActive trigger clearedBy hist
  | .workflow initial transitions forbidInState =>
    let cur := specWfState initial transitions hist
    !(forbidInState.any fun (st, pat) => (st == "*" || st == cur) && matchesCall pat c)
  | .limit target maxCount mode resetBy =>
    if !matchesCall target c then true
    else
      match mode with
      | .total => specLimitTotal target resetBy hist < maxCount
      | .distinctBy k =>
        let seen := specLimitDistinct target k resetBy hist
        match c.args.lookup k with
        | some v => seen.contains v || seen.length < maxCount
        | none => seen.length < maxCount
      | .consecutiveSame k =>
        let (lastOpt, streak) := specLimitStreak target k resetBy hist
        match c.args.lookup k with
        | some v => !(lastOpt == some v && streak >= maxCount)
        | none => true
  | .deny target =>
    !matchesCall target c

/-- 单条规则的命题规范语义（与 `check` 等价）。 -/
def Satisfies (r : Rule) (hist : List Event) (c : Call) : Prop :=
  check r hist c = true

/-- 一组规则全部满足才放行。 -/
def allowed (rules : List Rule) (hist : List Event) (c : Call) : Bool :=
  rules.all (fun r => check r hist c)

theorem check_iff (r : Rule) (hist : List Event) (c : Call) :
    check r hist c = true ↔ Satisfies r hist c := Iff.rfl

theorem allowed_iff (rules : List Rule) (hist : List Event) (c : Call) :
    allowed rules hist c = true ↔ ∀ r ∈ rules, Satisfies r hist c := by
  unfold allowed Satisfies
  exact List.all_eq_true

/-- 整条执行轨迹（最新在前）：每次提交事件前，其调用均已获检查器放行。 -/
inductive Run (rules : List Rule) : List Event → Prop where
  | nil : Run rules []
  | step {hist : List Event} (e : Event) :
      Run rules hist → allowed rules hist e.call = true → Run rules (e :: hist)

/-- 主轨迹可靠性定理：受控轨迹中任意一步 `e`，相对于之前全部历史 `older`，满足每一条规则。 -/
theorem run_sound {rules : List Rule} {log : List Event} (hrun : Run rules log) :
    ∀ newer e older, log = newer ++ e :: older →
      ∀ r ∈ rules, Satisfies r older e.call := by
  induction hrun with
  | nil =>
    intro newer e older h
    cases newer <;> simp at h
  | @step hist e' _ hallow ih =>
    intro newer e older h
    cases newer with
    | nil =>
      simp at h
      obtain ⟨rfl, rfl⟩ := h
      exact (allowed_iff rules _ _).1 hallow
    | cons _ newer' =>
      simp at h
      obtain ⟨_, h2⟩ := h
      exact ih newer' e older h2

/-! ## 4. 原语级形式化安全定理（零 `sorry`） -/

/-- 定理 P1（`requireSince` 无绑定存在性 & 成功性）：
    若 `specSinceFlag need invOpt hist = true` 且 `need.requireOk = true`，
    则历史中必然存在一次**执行成功**的匹配 `need` 的前置事件，且其后没有任何失效事件。 -/
theorem sinceFlag_implies_ok_witness (need : Pattern) (invOpt : Option Pattern)
    (hok : need.requireOk = true) (hist : List Event)
    (h : specSinceFlag need invOpt hist = true) :
    ∃ pre e post, hist = pre ++ e :: post ∧
      matchesEvent need e = true ∧ e.ok = true ∧
      ∀ x ∈ pre, isUnboundInvalid invOpt x = false := by
  induction hist with
  | nil => simp [specSinceFlag] at h
  | cons hd tl ih =>
    unfold specSinceFlag at h
    cases hinv : isUnboundInvalid invOpt hd with
    | true => simp [hinv] at h
    | false =>
      simp only [hinv, Bool.false_eq_true, ↓reduceIte] at h
      cases hneed : matchesEvent need hd with
      | true =>
        have hdok : hd.ok = true := by
          unfold matchesEvent at hneed
          simp [hok] at hneed
          exact hneed.1.1
        exact ⟨[], hd, tl, rfl, hneed, hdok, fun _ hm => by cases hm⟩
      | false =>
        simp only [hneed, Bool.false_eq_true, ↓reduceIte] at h
        obtain ⟨pre, e, post, hsplit, hme, heok, hnoinv⟩ := ih h
        refine ⟨hd :: pre, e, post, by simp [hsplit], hme, heok, ?_⟩
        intro x hx
        cases hx with
        | head => exact hinv
        | tail _ ht => exact hnoinv x ht

/-- 定理 P2（`requireSince` 绑定存在性 & 失败调用不算数 & 失效保护）：
    若 `specSinceBoundFlag need b invOpt v hist = true` 且 `need.requireOk = true`，
    则历史中必然存在一次执行成功且绑定字段等于 `v` 的前置事件，且其后未对该值失效。 -/
theorem sinceBoundFlag_implies_ok_witness (need : Pattern) (b : Binding)
    (invOpt : Option Pattern) (v : Val) (hok : need.requireOk = true) (hist : List Event)
    (h : specSinceBoundFlag need b invOpt v hist = true) :
    ∃ pre e post, hist = pre ++ e :: post ∧
      matchesEvent need e = true ∧ e.ok = true ∧ e.get b.earlierField = some v ∧
      ∀ x ∈ pre, isBoundInvalid invOpt b v x = false := by
  induction hist with
  | nil => simp [specSinceBoundFlag] at h
  | cons hd tl ih =>
    unfold specSinceBoundFlag at h
    cases hinv : isBoundInvalid invOpt b v hd with
    | true => simp [hinv] at h
    | false =>
      simp only [hinv, Bool.false_eq_true, ↓reduceIte] at h
      cases hw : isBoundWitness need b v hd with
      | true =>
        unfold isBoundWitness at hw
        simp only [Bool.and_eq_true, beq_iff_eq] at hw
        have hdok : hd.ok = true := by
          have hme := hw.1
          unfold matchesEvent at hme
          simp [hok] at hme
          exact hme.1.1
        exact ⟨[], hd, tl, rfl, hw.1, hdok, hw.2, fun _ hm => by cases hm⟩
      | false =>
        simp only [hw, Bool.false_eq_true, ↓reduceIte] at h
        obtain ⟨pre, e, post, hsplit, hme, heok, hget, hnoinv⟩ := ih h
        refine ⟨hd :: pre, e, post, by simp [hsplit], hme, heok, hget, ?_⟩
        intro x hx
        cases hx with
        | head => exact hinv
        | tail _ ht => exact hnoinv x ht

/-- 定理 P3（`forbidAfter` 因果禁忌可靠性）：
    若历史上触发了 `trigger`（且该事件本身不是解除事件）且之后未发生 `clearedBy`，
    则任何匹配 `forbidden` 的调用必被拦截。 -/
theorem forbidAfter_blocks_after_trigger (id : String) (msg : Option String)
    (trigger forbidden : Pattern) (clearedBy : Option Pattern)
    (pre : List Event) (trig : Event) (post : List Event) (c : Call)
    (htrig : matchesEvent trigger trig = true)
    (hnotClearTrig : match clearedBy with | some cl => matchesEvent cl trig = false | none => true)
    (hnoClear : ∀ x ∈ pre, match clearedBy with | some cl => matchesEvent cl x = false | none => true)
    (hforb : matchesCall forbidden c = true) :
    check ⟨id, .forbidAfter trigger forbidden clearedBy, msg⟩ (pre ++ trig :: post) c = false := by
  have hact : specForbidActive trigger clearedBy (pre ++ trig :: post) = true := by
    cases clearedBy with
    | none =>
      induction pre with
      | nil => simp [specForbidActive, htrig]
      | cons hd tl ih =>
        simp only [List.cons_append, specForbidActive]
        by_cases hmt : matchesEvent trigger hd = true
        · simp [hmt]
        · simp [hmt, ih (fun x hx => hnoClear x (List.mem_cons_of_mem _ hx))]
    | some cl =>
      dsimp at hnotClearTrig hnoClear
      induction pre with
      | nil => simp [specForbidActive, hnotClearTrig, htrig]
      | cons hd tl ih =>
        simp only [List.cons_append, specForbidActive]
        have hhd : matchesEvent cl hd = false := hnoClear hd List.mem_cons_self
        simp only [hhd, Bool.false_eq_true, ↓reduceIte]
        by_cases hmt : matchesEvent trigger hd = true
        · simp [hmt]
        · simp [hmt, ih (fun x hx => hnoClear x (List.mem_cons_of_mem _ hx))]
  simp [check, hforb, hact]

/-- 定理 P4（`deny` 无条件护栏可靠性）：匹配 `deny` 规则的调用绝不会被放行。 -/
theorem deny_rule_blocks (id : String) (msg : Option String) (target : Pattern)
    (hist : List Event) (c : Call) (hm : matchesCall target c = true) :
    check ⟨id, .deny target, msg⟩ hist c = false := by
  simp [check, hm]

/-! ## 5. O(1) 增量索引引擎 (`FastState`) 与等价性主定理 -/

/-- 单条规则的增量状态摘要（无需保存完整历史）。 -/
inductive RuleState where
  | stateless
  | flag (active : Bool)
  | count (n : Nat)
  | valSet (vals : List Val)
  | valBag (vals : List Val)
  | wf (current : String)
  | streak (last : Option Val) (n : Nat)
  deriving DecidableEq, Repr

def initRuleState (r : Rule) : RuleState :=
  match r.kind with
  | .requireSince _ _ bindOpt _ consumeOnce =>
    match bindOpt with
    | none => if consumeOnce then .count 0 else .flag false
    | some _ => if consumeOnce then .valBag [] else .valSet []
  | .forbidAfter _ _ _ => .flag false
  | .workflow initial _ _ => .wf initial
  | .limit _ _ mode _ =>
    match mode with
    | .total => .count 0
    | .distinctBy _ => .valSet []
    | .consecutiveSame _ => .streak none 0
  | .deny _ => .stateless

/-- 当新事件 `e` 提交后，增量更新单条规则的 `RuleState`（O(1) / O(|active|)）。 -/
def stepRuleState (r : Rule) (st : RuleState) (e : Event) : RuleState :=
  match r.kind with
  | .requireSince target need bindOpt invOpt consumeOnce =>
    match bindOpt with
    | none =>
      if consumeOnce then
        let prev := match st with | .count n => n | _ => 0
        if isUnboundInvalid invOpt e then .count 0
        else
          let added := if matchesEvent need e then prev + 1 else prev
          .count (if matchesEvent target e then added - 1 else added)
      else
        let prev := match st with | .flag b => b | _ => false
        if isUnboundInvalid invOpt e then .flag false
        else if matchesEvent need e then .flag true
        else .flag prev
    | some b =>
      if consumeOnce then
        let prev := match st with | .valBag xs => xs | _ => []
        let afterInv :=
          match invOpt with
          | none => prev
          | some inv =>
            if !matchesEvent inv e then prev
            else
              match b.invalidateField with
              | none => []
              | some f =>
                match e.get f with
                | some w => removeAll w prev
                | none => prev
        -- Check whether e invalidated a specific value w so witness/consume obey exact spec precedence:
        -- In spec: if isBoundInvalid invOpt b v e then 0 else (prev + witness - consume)
        -- Notice: if invOpt matches e with invalidateField = none, ALL values become 0!
        match invOpt with
        | some inv =>
          if matchesEvent inv e && b.invalidateField.isNone then
            .valBag []
          else
            let afterAdd :=
              if matchesEvent need e then
                match e.get b.earlierField with
                | some w => if isBoundInvalid invOpt b w e then afterInv else w :: afterInv
                | none => afterInv
              else afterInv
            let afterCons :=
              if matchesEvent target e then
                match e.call.args.lookup b.targetArg with
                | some w => if isBoundInvalid invOpt b w e then afterAdd else removeOne w afterAdd
                | none => afterAdd
              else afterAdd
            .valBag afterCons
        | none =>
          let afterAdd :=
            if matchesEvent need e then
              match e.get b.earlierField with
              | some w => w :: prev
              | none => prev
            else prev
          let afterCons :=
            if matchesEvent target e then
              match e.call.args.lookup b.targetArg with
              | some w => removeOne w afterAdd
              | none => afterAdd
            else afterAdd
          .valBag afterCons
      else
        let prev := match st with | .valSet xs => xs | _ => []
        let afterAdd :=
          if matchesEvent need e then
            match e.get b.earlierField with
            | some w => insertUnique w prev
            | none => prev
          else prev
        let afterInv :=
          match invOpt with
          | none => afterAdd
          | some inv =>
            if !matchesEvent inv e then afterAdd
            else
              match b.invalidateField with
              | none => []
              | some f =>
                match e.get f with
                | some w => removeAll w afterAdd
                | none => afterAdd
        .valSet afterInv
  | .forbidAfter trigger _ clearedBy =>
    let prev := match st with | .flag b => b | _ => false
    match clearedBy with
    | some cl =>
      if matchesEvent cl e then .flag false
      else if matchesEvent trigger e then .flag true
      else .flag prev
    | none =>
      if matchesEvent trigger e then .flag true
      else .flag prev
  | .workflow initial transitions _ =>
    let cur := match st with | .wf s => s | _ => initial
    .wf (wfStep transitions cur e)
  | .limit target _ mode resetBy =>
    match mode with
    | .total =>
      let prev := match st with | .count n => n | _ => 0
      if isUnboundInvalid resetBy e then .count 0
      else .count (prev + (if matchesEvent target e then 1 else 0))
    | .distinctBy k =>
      let prev := match st with | .valSet xs => xs | _ => []
      if isUnboundInvalid resetBy e then .valSet []
      else if matchesEvent target e then
        match e.call.args.lookup k with
        | some v => .valSet (insertUnique v prev)
        | none => .valSet prev
      else .valSet prev
    | .consecutiveSame k =>
      let prev := match st with | .streak lp n => (lp, n) | _ => (none, 0)
      if isUnboundInvalid resetBy e then .streak none 0
      else if matchesEvent target e then
        match e.call.args.lookup k with
        | some v =>
          let nxt := nextStreakVal prev v
          .streak nxt.1 nxt.2
        | none => .streak prev.1 prev.2
      else .streak prev.1 prev.2
  | .deny _ => .stateless

/-- O(1) 单规则快速检查器。 -/
def checkRuleFast (r : Rule) (st : RuleState) (c : Call) : Bool :=
  match r.kind with
  | .requireSince target _ bindOpt _ consumeOnce =>
    if !matchesCall target c then true
    else
      match bindOpt with
      | none =>
        if consumeOnce then
          match st with | .count n => n > 0 | _ => false
        else
          match st with | .flag b => b | _ => false
      | some b =>
        match c.args.lookup b.targetArg with
        | none => false
        | some v =>
          if consumeOnce then
            match st with | .valBag xs => countEq v xs > 0 | _ => false
          else
            match st with | .valSet xs => xs.contains v | _ => false
  | .forbidAfter _ forbidden _ =>
    if !matchesCall forbidden c then true
    else match st with | .flag b => !b | _ => true
  | .workflow initial _ forbidInState =>
    let cur := match st with | .wf s => s | _ => initial
    !(forbidInState.any fun (stName, pat) => (stName == "*" || stName == cur) && matchesCall pat c)
  | .limit target maxCount mode _ =>
    if !matchesCall target c then true
    else
      match mode with
      | .total =>
        match st with | .count n => n < maxCount | _ => false
      | .distinctBy k =>
        let seen := match st with | .valSet xs => xs | _ => []
        match c.args.lookup k with
        | some v => seen.contains v || seen.length < maxCount
        | none => seen.length < maxCount
      | .consecutiveSame k =>
        let (lastOpt, streak) := match st with | .streak lp n => (lp, n) | _ => (none, 0)
        match c.args.lookup k with
        | some v => !(lastOpt == some v && streak >= maxCount)
        | none => true
  | .deny target =>
    !matchesCall target c

/-- 在最新在前的日志上重放单规则增量状态。 -/
def replayRuleState (r : Rule) : List Event → RuleState
  | [] => initRuleState r
  | e :: older => stepRuleState r (replayRuleState r older) e

/-! ### 增量实现 ↔ 全量日志规范等价性引理（零 `sorry`） -/

private theorem contains_insertUnique (v w : Val) (xs : List Val) :
    (insertUnique w xs).contains v = (w == v || xs.contains v) := by
  unfold insertUnique
  cases h : xs.contains w with
  | true =>
    simp only [↓reduceIte]
    by_cases hwv : w = v
    · subst hwv; rw [h]; simp
    · have hne : (w == v) = false := beq_false_of_ne hwv
      simp [hne]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, List.contains_cons]
    by_cases hwv : w = v
    · subst hwv; simp
    · have hne1 : (v == w) = false := beq_false_of_ne (Ne.symm hwv)
      have hne2 : (w == v) = false := beq_false_of_ne hwv
      simp [hne1, hne2]

private theorem contains_removeAll (v w : Val) (xs : List Val) :
    (removeAll w xs).contains v = (v != w && xs.contains v) := by
  induction xs with
  | nil => simp [removeAll]
  | cons x tl ih =>
    simp only [removeAll, List.filter_cons]
    by_cases hxw : x = w
    · subst hxw
      simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      have ih' : (removeAll x tl).contains v = (v != x && tl.contains v) := ih
      unfold removeAll at ih'
      rw [ih']
      by_cases hvx : v = x
      · subst hvx; simp
      · have hne : (v == x) = false := beq_false_of_ne hvx
        simp [hvx]
    · have hne : (x != w) = true := bne_iff_ne.mpr hxw
      simp only [hne, ↓reduceIte, List.contains_cons]
      have ih' : (removeAll w tl).contains v = (v != w && tl.contains v) := ih
      unfold removeAll at ih'
      rw [ih']
      by_cases hvx : v = x
      · subst hvx; simp [bne_iff_ne, hxw]
      · have hne2 : (v == x) = false := beq_false_of_ne hvx
        simp [hne2]

private theorem countEq_removeAll_self (v : Val) (xs : List Val) :
    countEq v (removeAll v xs) = 0 := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    simp only [removeAll, List.filter_cons]
    by_cases hxv : x = v
    · subst hxv; simp [removeAll] at ih ⊢; exact ih
    · have hne : (x != v) = true := bne_iff_ne.mpr hxv
      have hne2 : (x == v) = false := beq_false_of_ne hxv
      simp only [hne, ↓reduceIte, countEq, hne2, Bool.false_eq_true, Nat.zero_add]
      exact ih

private theorem countEq_removeAll_ne (v w : Val) (hne : v ≠ w) (xs : List Val) :
    countEq v (removeAll w xs) = countEq v xs := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    simp only [removeAll, List.filter_cons]
    by_cases hxw : x = w
    · subst hxw
      have hne2 : (x == v) = false := beq_false_of_ne (Ne.symm hne)
      simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, countEq, hne2, Nat.zero_add]
      exact ih
    · have hb : (x != w) = true := bne_iff_ne.mpr hxw
      simp only [hb, ↓reduceIte, countEq]
      unfold removeAll at ih
      rw [ih]

private theorem countEq_removeOne_self (v : Val) (xs : List Val) :
    countEq v (removeOne v xs) = countEq v xs - 1 := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    unfold removeOne
    by_cases hxv : x = v
    · subst hxv; simp [countEq]
    · have hne : (x == v) = false := beq_false_of_ne hxv
      simp only [hne, Bool.false_eq_true, ↓reduceIte, countEq, Nat.zero_add]
      exact ih

private theorem countEq_removeOne_ne (v w : Val) (hne : v ≠ w) (xs : List Val) :
    countEq v (removeOne w xs) = countEq v xs := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    unfold removeOne
    by_cases hxw : x = w
    · subst hxw
      have hne2 : (x == v) = false := beq_false_of_ne (Ne.symm hne)
      simp [countEq, hne2]
    · have hne2 : (x == w) = false := beq_false_of_ne hxw
      simp only [hne2, Bool.false_eq_true, ↓reduceIte, countEq]
      rw [ih]

/-- 核心等价引理：单条规则的增量状态重放精确对应其参考规范函数。 -/
theorem replay_checkRuleFast_eq_check (r : Rule) (hist : List Event) (c : Call) :
    checkRuleFast r (replayRuleState r hist) c = check r hist c := by
  rcases r with ⟨id, kind, msg⟩
  cases kind with
  | deny target =>
    simp [checkRuleFast, check]
  | forbidAfter trigger forbidden clearedBy =>
    have hst : replayRuleState ⟨id, .forbidAfter trigger forbidden clearedBy, msg⟩ hist =
        .flag (specForbidActive trigger clearedBy hist) := by
      cases clearedBy with
      | none =>
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specForbidActive]
          split <;> rfl
      | some cl =>
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specForbidActive]
          split
          · rfl
          · split <;> rfl
    rw [hst]
    simp [checkRuleFast, check]
  | workflow initial transitions forbidInState =>
    have hst : replayRuleState ⟨id, .workflow initial transitions forbidInState, msg⟩ hist =
        .wf (specWfState initial transitions hist) := by
      induction hist with
      | nil => rfl
      | cons e older ih =>
        simp only [replayRuleState, ih, stepRuleState, specWfState]
    rw [hst]
    simp [checkRuleFast, check]
  | limit target maxCount mode resetBy =>
    cases mode with
    | total =>
      have hst : replayRuleState ⟨id, .limit target maxCount .total resetBy, msg⟩ hist =
          .count (specLimitTotal target resetBy hist) := by
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specLimitTotal]
          split <;> rfl
      rw [hst]; simp [checkRuleFast, check]
    | distinctBy k =>
      have hst : replayRuleState ⟨id, .limit target maxCount (.distinctBy k) resetBy, msg⟩ hist =
          .valSet (specLimitDistinct target k resetBy hist) := by
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specLimitDistinct]
          split
          · rfl
          · split
            · cases e.call.args.lookup k <;> rfl
            · rfl
      rw [hst]; simp [checkRuleFast, check]
    | consecutiveSame k =>
      have hst : replayRuleState ⟨id, .limit target maxCount (.consecutiveSame k) resetBy, msg⟩ hist =
          .streak (specLimitStreak target k resetBy hist).1 (specLimitStreak target k resetBy hist).2 := by
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specLimitStreak]
          split
          · rfl
          · split
            · cases e.call.args.lookup k <;> rfl
            · rfl
      rw [hst]; simp [checkRuleFast, check]
  | requireSince target need bindOpt invOpt consumeOnce =>
    cases bindOpt with
    | none =>
      cases consumeOnce with
      | false =>
        have hst : replayRuleState ⟨id, .requireSince target need none invOpt false, msg⟩ hist =
            .flag (specSinceFlag need invOpt hist) := by
          induction hist with
          | nil => rfl
          | cons e older ih =>
            simp only [replayRuleState, ih, stepRuleState, specSinceFlag, Bool.false_eq_true, ↓reduceIte]
            split
            · rfl
            · split <;> rfl
        rw [hst]; simp [checkRuleFast, check]
      | true =>
        have hst : replayRuleState ⟨id, .requireSince target need none invOpt true, msg⟩ hist =
            .count (specSinceCount target need invOpt hist) := by
          induction hist with
          | nil => rfl
          | cons e older ih =>
            simp only [replayRuleState, ih, stepRuleState, specSinceCount, ↓reduceIte]
            split <;> rfl
        rw [hst]; simp [checkRuleFast, check]
    | some b =>
      cases consumeOnce with
      | false =>
        have hst : ∃ xs, replayRuleState ⟨id, .requireSince target need (some b) invOpt false, msg⟩ hist = .valSet xs ∧
            ∀ v, xs.contains v = specSinceBoundFlag need b invOpt v hist := by
          cases invOpt with
          | none =>
            induction hist with
            | nil => exact ⟨[], rfl, fun _ => rfl⟩
            | cons e older ih =>
              obtain ⟨xs, hxs, heq⟩ := ih
              simp only [replayRuleState, hxs, stepRuleState, Bool.false_eq_true, ↓reduceIte]
              refine ⟨_, rfl, fun v => ?_⟩
              simp only [specSinceBoundFlag, isBoundInvalid, Bool.false_eq_true, ↓reduceIte]
              unfold isBoundWitness
              cases hmn : matchesEvent need e with
              | false =>
                simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                exact heq v
              | true =>
                simp only [↓reduceIte, Bool.true_and]
                cases hg : e.get b.earlierField with
                | none =>
                  simp only [beq_iff_eq, reduceCtorEq, ↓reduceIte]
                  exact heq v
                | some w =>
                  rw [contains_insertUnique, heq v]
                  by_cases hwv : w = v
                  · subst hwv; simp
                  · simp [beq_false_of_ne hwv]
          | some inv =>
            induction hist with
            | nil => exact ⟨[], rfl, fun _ => rfl⟩
            | cons e older ih =>
              obtain ⟨xs, hxs, heq⟩ := ih
              simp only [replayRuleState, hxs, stepRuleState, Bool.false_eq_true, ↓reduceIte]
              refine ⟨_, rfl, fun v => ?_⟩
              unfold specSinceBoundFlag isBoundInvalid
              have hadd :
                  (if matchesEvent need e = true then
                    match e.get b.earlierField with
                    | some w => insertUnique w xs
                    | none => xs
                  else xs).contains v = (isBoundWitness need b v e || xs.contains v) := by
                unfold isBoundWitness
                cases hmn : matchesEvent need e with
                | false => simp
                | true =>
                  simp only [↓reduceIte, Bool.true_and]
                  cases hg : e.get b.earlierField with
                  | none => simp
                  | some w =>
                    rw [contains_insertUnique]
                    by_cases hwv : w = v
                    · subst hwv; simp
                    · simp [beq_false_of_ne hwv]
              cases hmi : matchesEvent inv e with
              | false =>
                simp only [hmi, Bool.not_false, ↓reduceIte, Bool.false_eq_true]
                rw [hadd, heq v]
                cases isBoundWitness need b v e <;> simp
              | true =>
                simp only [hmi, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases hf : b.invalidateField with
                | none => simp
                | some f =>
                  dsimp only
                  split
                  · next w hgf =>
                    simp only [hgf]
                    rw [contains_removeAll, hadd, heq v]
                    by_cases hvw : v = w
                    · subst hvw; simp
                    · have hb1 : (v != w) = true := bne_iff_ne.mpr hvw
                      simp only [hb1, Bool.true_and, Option.some.injEq, beq_iff_eq, Ne.symm hvw, ↓reduceIte]
                      cases isBoundWitness need b v e <;> simp
                  · next hgf =>
                    simp only [hgf, beq_iff_eq, reduceCtorEq, ↓reduceIte]
                    rw [hadd, heq v]
                    cases isBoundWitness need b v e <;> simp
        obtain ⟨xs, hxs, heq⟩ := hst
        rw [hxs]
        simp only [checkRuleFast, check, Bool.false_eq_true, ↓reduceIte]
        split
        · rfl
        · cases c.args.lookup b.targetArg with
          | none => rfl
          | some v => exact heq v
      | true =>
        have hst : ∃ xs, replayRuleState ⟨id, .requireSince target need (some b) invOpt true, msg⟩ hist = .valBag xs ∧
            ∀ v, countEq v xs = specSinceBoundCount target need b invOpt v hist := by
          cases invOpt with
          | none =>
            induction hist with
            | nil => exact ⟨[], rfl, fun _ => rfl⟩
            | cons e older ih =>
              obtain ⟨xs, hxs, heq⟩ := ih
              simp only [replayRuleState, hxs, stepRuleState, ↓reduceIte]
              refine ⟨_, rfl, fun v => ?_⟩
              simp only [specSinceBoundCount, isBoundInvalid, Bool.false_eq_true, ↓reduceIte]
              have hadd : ∀ (base : List Val),
                  countEq v (if matchesEvent need e = true then
                    match e.get b.earlierField with
                    | some w => w :: base
                    | none => base
                  else base) = if isBoundWitness need b v e = true then countEq v base + 1 else countEq v base := by
                intro base
                unfold isBoundWitness
                cases hmn : matchesEvent need e with
                | false => simp
                | true =>
                  simp only [↓reduceIte, Bool.true_and]
                  cases hg : e.get b.earlierField with
                  | none => simp
                  | some w =>
                    by_cases hwv : w = v
                    · subst hwv; simp [countEq]; omega
                    · simp [countEq, beq_false_of_ne hwv]
              have hcons : ∀ (base : List Val),
                  countEq v (if matchesEvent target e = true then
                    match e.call.args.lookup b.targetArg with
                    | some w => removeOne w base
                    | none => base
                  else base) = if isBoundConsume target b v e = true then countEq v base - 1 else countEq v base := by
                intro base
                unfold isBoundConsume
                cases hmt : matchesEvent target e with
                | false => simp
                | true =>
                  simp only [↓reduceIte, Bool.true_and]
                  cases hl : e.call.args.lookup b.targetArg with
                  | none => simp
                  | some w =>
                    by_cases hwv : w = v
                    · subst hwv; simp [countEq_removeOne_self]
                    · simp [countEq_removeOne_ne v w (Ne.symm hwv), beq_false_of_ne hwv]
              rw [hcons, hadd, heq]
          | some inv =>
            induction hist with
            | nil => exact ⟨[], rfl, fun _ => rfl⟩
            | cons e older ih =>
              obtain ⟨xs, hxs, heq⟩ := ih
              simp only [replayRuleState, hxs, stepRuleState, ↓reduceIte]
              by_cases hglobal : (matchesEvent inv e && b.invalidateField.isNone) = true
              · simp only [hglobal, ↓reduceIte]
                refine ⟨[], rfl, fun v => ?_⟩
                simp only [Bool.and_eq_true] at hglobal
                have hbi : isBoundInvalid (some inv) b v e = true := by
                  unfold isBoundInvalid
                  dsimp only
                  rw [hglobal.1]
                  cases hf : b.invalidateField with
                  | none => rfl
                  | some _ => rw [hf] at hglobal; cases hglobal.2
                simp [specSinceBoundCount, hbi, countEq]
              · simp only [hglobal, Bool.false_eq_true, ↓reduceIte]
                refine ⟨_, rfl, fun v => ?_⟩
                unfold specSinceBoundCount
                have hinvBase : countEq v (if !matchesEvent inv e then xs else
                    match b.invalidateField with
                    | none => []
                    | some f => match e.get f with | some w => removeAll w xs | none => xs) =
                    if isBoundInvalid (some inv) b v e = true then 0 else countEq v xs := by
                  unfold isBoundInvalid
                  dsimp only
                  by_cases hmi : matchesEvent inv e = true
                  · simp only [hmi, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                    cases b.invalidateField with
                    | none => simp [countEq]
                    | some f =>
                      dsimp only
                      split
                      · next w hgf =>
                        simp only [hgf]
                        by_cases hvw : v = w
                        · subst hvw; simp [countEq_removeAll_self]
                        · simp [countEq_removeAll_ne v w hvw, Ne.symm hvw]
                      · next hgf =>
                        simp [hgf]
                  · have hmf : matchesEvent inv e = false := by
                      cases hm : matchesEvent inv e <;> simp_all
                    simp [hmf]
                have hadd : ∀ (base : List Val),
                    countEq v (if matchesEvent need e = true then
                      match e.get b.earlierField with
                      | some w => if isBoundInvalid (some inv) b w e = true then base else w :: base
                      | none => base
                    else base) =
                    if isBoundInvalid (some inv) b v e = true then countEq v base
                    else if isBoundWitness need b v e = true then countEq v base + 1
                    else countEq v base := by
                  intro base
                  unfold isBoundWitness
                  cases hmn : matchesEvent need e with
                  | false =>
                    cases isBoundInvalid (some inv) b v e <;> simp
                  | true =>
                    simp only [↓reduceIte, Bool.true_and]
                    cases hg : e.get b.earlierField with
                    | none =>
                      cases isBoundInvalid (some inv) b v e <;> simp
                    | some w =>
                      by_cases hwv : w = v
                      · subst hwv
                        cases hbi : isBoundInvalid (some inv) b w e with
                        | true => simp [hbi]
                        | false => simp [hbi, countEq]; omega
                      · have hne : (w == v) = false := beq_false_of_ne hwv
                        cases hbiw : isBoundInvalid (some inv) b w e <;>
                        cases hbiv : isBoundInvalid (some inv) b v e <;>
                        simp [hbiw, hne, countEq]
                have hcons : ∀ (base : List Val),
                    countEq v (if matchesEvent target e = true then
                      match e.call.args.lookup b.targetArg with
                      | some w => if isBoundInvalid (some inv) b w e = true then base else removeOne w base
                      | none => base
                    else base) =
                    if isBoundInvalid (some inv) b v e = true then countEq v base
                    else if isBoundConsume target b v e = true then countEq v base - 1
                    else countEq v base := by
                  intro base
                  unfold isBoundConsume
                  cases hmt : matchesEvent target e with
                  | false =>
                    cases isBoundInvalid (some inv) b v e <;> simp
                  | true =>
                    simp only [↓reduceIte, Bool.true_and]
                    cases hl : e.call.args.lookup b.targetArg with
                    | none =>
                      cases isBoundInvalid (some inv) b v e <;> simp
                    | some w =>
                      by_cases hwv : w = v
                      · subst hwv
                        cases hbi : isBoundInvalid (some inv) b w e with
                        | true => simp [hbi]
                        | false => simp [hbi, countEq_removeOne_self]
                      · have hne : (w == v) = false := beq_false_of_ne hwv
                        cases hbiw : isBoundInvalid (some inv) b w e <;>
                        cases hbiv : isBoundInvalid (some inv) b v e <;>
                        simp [hbiw, hne, countEq_removeOne_ne v w (Ne.symm hwv)]
                rw [hcons, hadd, hinvBase, heq]
                cases isBoundInvalid (some inv) b v e <;> simp
        obtain ⟨xs, hxs, heq⟩ := hst
        rw [hxs]
        simp only [checkRuleFast, check, ↓reduceIte]
        split
        · rfl
        · cases c.args.lookup b.targetArg with
          | none => rfl
          | some v => simp [heq v]

/-- 规则组的增量状态列表（与 `rules` 一一对应）。 -/
abbrev FastState := List RuleState

def initFast (rules : List Rule) : FastState :=
  rules.map initRuleState

def stepFast (rules : List Rule) (sts : FastState) (e : Event) : FastState :=
  (rules.zip sts).map fun (r, st) => stepRuleState r st e

def replayFast (rules : List Rule) : List Event → FastState
  | [] => initFast rules
  | e :: older => stepFast rules (replayFast rules older) e

def checkFast (rules : List Rule) (sts : FastState) (c : Call) : Bool :=
  (rules.zip sts).all fun (r, st) => checkRuleFast r st c

private theorem map_zip_map (rs : List Rule) (f : Rule → RuleState) (g : Rule → RuleState → RuleState) :
    (rs.zip (rs.map f)).map (fun (r, st) => g r st) = rs.map (fun r => g r (f r)) := by
  induction rs with
  | nil => rfl
  | cons r rest ih => simp [ih]

private theorem replayFast_eq_map (rules : List Rule) (hist : List Event) :
    replayFast rules hist = rules.map (fun r => replayRuleState r hist) := by
  induction hist with
  | nil => rfl
  | cons e older ih =>
    simp only [replayFast, ih, stepFast, replayRuleState]
    exact map_zip_map rules (fun r => replayRuleState r older) (fun r st => stepRuleState r st e)

/-- 👑 皇冠定理（O(1) 增量索引 ↔ 全量日志规范 100% 判决等价，零 `sorry`）：
    对任意规则集 `rules`、任意长度的历史日志 `hist`、任意新调用 `c`，
    增量快速引擎 `checkFast` 的放行判决与基于全量日志的规范 `allowed` 恒等！ -/
theorem checkFast_eq_allowed (rules : List Rule) (hist : List Event) (c : Call) :
    checkFast rules (replayFast rules hist) c = allowed rules hist c := by
  rw [replayFast_eq_map]
  unfold checkFast allowed
  induction rules with
  | nil => rfl
  | cons r rs ih =>
    simp [replay_checkRuleFast_eq_check, ih]

/-! ## 5b. 并发三阶段预占语义（Reserve → Commit / Release，杜绝并行调用超发） -/

/-- 对单条处于进行中（已通过 `PreCheck` 但尚未 `PostCommit`）的并发调用 `p` 做保守预占。
    重要不变量：预占**只会扣减单次消费额度或累加限额计数**，绝不会提前伪造前置证据！ -/
def reserveRuleState (r : Rule) (st : RuleState) (p : Call) : RuleState :=
  match r.kind with
  | .requireSince target _ none _ true =>
    let cur := match st with | .count n => n | _ => 0
    if matchesCall target p then .count (cur - 1) else .count cur
  | .requireSince target _ (some b) _ true =>
    let cur := match st with | .valBag xs => xs | _ => []
    if matchesCall target p then
      match p.args.lookup b.targetArg with
      | some w => .valBag (removeOne w cur)
      | none => .valBag cur
    else .valBag cur
  | .limit target _ .total _ =>
    let cur := match st with | .count n => n | _ => 0
    if matchesCall target p then .count (cur + 1) else .count cur
  | .limit target _ (.distinctBy k) _ =>
    let cur := match st with | .valSet xs => xs | _ => []
    if matchesCall target p then
      match p.args.lookup k with
      | some v => .valSet (insertUnique v cur)
      | none => .valSet cur
    else .valSet cur
  | .limit target _ (.consecutiveSame k) _ =>
    let cur := match st with | .streak lp n => (lp, n) | _ => (none, 0)
    if matchesCall target p then
      match p.args.lookup k with
      | some v =>
        let nxt := nextStreakVal cur v
        .streak nxt.1 nxt.2
      | none => .streak cur.1 cur.2
    else .streak cur.1 cur.2
  | _ => st

def applyPending (r : Rule) (st : RuleState) (pending : List Call) : RuleState :=
  pending.foldl (reserveRuleState r) st

def checkRuleWithPending (r : Rule) (st : RuleState) (pending : List Call) (c : Call) : Bool :=
  checkRuleFast r (applyPending r st pending) c

def checkFastWithPending (rules : List Rule) (sts : FastState) (pending : List Call) (c : Call) : Bool :=
  (rules.zip sts).all fun (r, st) => checkRuleWithPending r st pending c

/-- 定理 R1（无并发时与 `checkFast` 恒等）：`pending = []` 时并发预占退化为普通 `checkFast`。 -/
theorem checkFastWithPending_nil (rules : List Rule) (sts : FastState) (c : Call) :
    checkFastWithPending rules sts [] c = checkFast rules sts c := rfl

private def countMatchingCalls (pat : Pattern) (cs : List Call) : Nat :=
  (cs.filter (matchesCall pat)).length

private theorem applyPending_consumeCount (id : String) (msg : Option String)
    (target need : Pattern) (invOpt : Option Pattern) (n : Nat) (pending : List Call) :
    applyPending ⟨id, .requireSince target need none invOpt true, msg⟩ (.count n) pending =
      .count (n - countMatchingCalls target pending) := by
  induction pending generalizing n with
  | nil => simp [applyPending, countMatchingCalls]
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState, countMatchingCalls, List.filter_cons]
    cases hm : matchesCall target p with
    | true =>
      simp only [↓reduceIte, List.length_cons]
      have hrec := ih (n - 1)
      unfold applyPending countMatchingCalls at hrec
      rw [hrec]
      congr 1
      omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hrec := ih n
      unfold applyPending countMatchingCalls at hrec
      exact hrec

/-- 定理 R2（单次消费并发防超发，零 `sorry`）：
    若当前有 `n` 份单次额度，且并发队列 `pending` 中已有至少 `n` 个匹配调用在执行，
    则任何新的匹配调用 `c` 数学上必然被拦截（绝不会发生并发双花）。 -/
theorem reserve_consumeOnce_blocks_when_exhausted (id : String) (msg : Option String)
    (target need : Pattern) (invOpt : Option Pattern) (n : Nat)
    (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hexh : n ≤ countMatchingCalls target pending) :
    checkRuleWithPending ⟨id, .requireSince target need none invOpt true, msg⟩ (.count n) pending c = false := by
  unfold checkRuleWithPending
  rw [applyPending_consumeCount]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have hz : n - countMatchingCalls target pending = 0 := Nat.sub_eq_zero_of_le hexh
  simp [hz]

private theorem applyPending_limitTotal (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (resetBy : Option Pattern) (n : Nat) (pending : List Call) :
    applyPending ⟨id, .limit target maxCount .total resetBy, msg⟩ (.count n) pending =
      .count (n + countMatchingCalls target pending) := by
  induction pending generalizing n with
  | nil => simp [applyPending, countMatchingCalls]
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState, countMatchingCalls, List.filter_cons]
    cases hm : matchesCall target p with
    | true =>
      simp only [↓reduceIte, List.length_cons]
      have hrec := ih (n + 1)
      unfold applyPending countMatchingCalls at hrec
      rw [hrec]
      congr 1
      omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hrec := ih n
      unfold applyPending countMatchingCalls at hrec
      exact hrec

/-- 定理 R3（总次数上限并发防超发，零 `sorry`）：
    若已提交 `n` 次且并发队列中有 `p` 次匹配调用，只要 `n + p ≥ maxCount`，
    新的匹配调用 `c` 数学上必然被拦截。 -/
theorem reserve_limitTotal_blocks_when_saturated (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (resetBy : Option Pattern) (n : Nat)
    (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hsat : n + countMatchingCalls target pending ≥ maxCount) :
    checkRuleWithPending ⟨id, .limit target maxCount .total resetBy, msg⟩ (.count n) pending c = false := by
  unfold checkRuleWithPending
  rw [applyPending_limitTotal]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  simp [Nat.not_lt.mpr hsat]

/-! ## 6. 状态感知纠错提示 & 抗上下文压缩摘要 -/

def renderTools (tools : List String) : String :=
  if tools.isEmpty then "any tool"
  else String.intercalate " / " tools

def renderVals (xs : List Val) : String :=
  "[" ++ String.intercalate ", " (xs.map Val.render) ++ "]"

/-- 基于 `RuleState` 生成状态感知的精确纠错提示（直接把合法句柄、当前阶段、当前计数告诉模型）。 -/
def hintFast (r : Rule) (st : RuleState) (c : Call) : String :=
  let prefixMsg := match r.message with
    | some m => m ++ " "
    | none => ""
  let body :=
    match r.kind with
    | .requireSince _target need bindOpt _ consumeOnce =>
      let needDesc := renderTools need.tools
      let onceNote := if consumeOnce then " (single-use)" else ""
      match bindOpt with
      | none =>
        s!"Before calling '{c.tool}', first satisfy '{needDesc}'{onceNote}."
      | some b =>
        let validList := match st with
          | .valSet xs => xs
          | .valBag xs => xs
          | _ => []
        let availNote :=
          if validList.isEmpty then " Currently none are active."
          else s!" Currently active valid values: {renderVals validList}."
        match c.args.lookup b.targetArg with
        | some v =>
          s!"No active successful '{needDesc}' has {b.earlierField.render} = {v.render}{onceNote}.{availNote} " ++
          s!"Call '{needDesc}' first or use an active valid '{b.targetArg}'."
        | none =>
          s!"'{c.tool}' must specify argument '{b.targetArg}' matching {b.earlierField.render} of an active '{needDesc}'.{availNote}"
    | .forbidAfter trigger _ clearedBy =>
      let trigDesc := renderTools trigger.tools
      let clearNote := match clearedBy with
        | some cl => s!" Cleared only by '{renderTools cl.tools}'."
        | none => " This restriction persists for the session."
      s!"'{c.tool}' is forbidden after '{trigDesc}' occurred.{clearNote}"
    | .workflow initial transitions _ =>
      let cur := match st with | .wf s => s | _ => initial
      let nexts := transitions.filter (fun t => t.fromState == "*" || t.fromState == cur)
      let nextDesc :=
        if nexts.isEmpty then "No outgoing transitions defined."
        else
          let items := nexts.map fun t => s!"'{renderTools t.onEvent.tools}' -> {t.toState}"
          "Available transitions: " ++ String.intercalate "; " items ++ "."
      s!"'{c.tool}' is forbidden in workflow state '{cur}'. {nextDesc}"
    | .limit _ maxCount mode resetBy =>
      let resetNote := match resetBy with
        | some rb => s!" Resettable via '{renderTools rb.tools}'."
        | none => ""
      match mode with
      | .total =>
        let cur := match st with | .count n => n | _ => 0
        s!"Call limit reached for '{c.tool}' ({cur}/{maxCount}).{resetNote}"
      | .distinctBy k =>
        let seen := match st with | .valSet xs => xs | _ => []
        s!"Distinct '{k}' limit reached ({seen.length}/{maxCount}); already touched: {renderVals seen}.{resetNote}"
      | .consecutiveSame k =>
        let streak := match st with | .streak _ n => n | _ => 0
        s!"Anti-loop triggered: repeated '{c.tool}' on the same '{k}' {streak}/{maxCount} consecutive times. Switch strategy or inspect errors.{resetNote}"
    | .deny _ =>
      s!"'{c.tool}' with these arguments is unconditionally denied by rule '{r.id}'."
  prefixMsg ++ body

/-- 基于增量状态收集所有违约项 `(ruleId, hint)`。 -/
def explainFast (rules : List Rule) (sts : FastState) (c : Call) : List (String × String) :=
  ((rules.zip sts).filter fun (r, st) => !checkRuleFast r st c).map fun (r, st) =>
    (r.id, hintFast r st c)

/-- 定理（快速解释与快速判决恒等，绝不矛盾）：无违约项 ⟺ 放行。 -/
theorem explainFast_nil_iff (rules : List Rule) (sts : FastState) (c : Call) :
    explainFast rules sts c = [] ↔ checkFast rules sts c = true := by
  simp [explainFast, checkFast, List.all_eq_true, List.filter_eq_nil_iff]

/-- 基于并发预占后的状态收集所有违约项 `(ruleId, hint)`。 -/
def explainFastWithPending (rules : List Rule) (sts : FastState) (pending : List Call) (c : Call) :
    List (String × String) :=
  ((rules.zip sts).filter fun (r, st) => !checkRuleWithPending r st pending c).map fun (r, st) =>
    (r.id, hintFast r (applyPending r st pending) c)

theorem explainFastWithPending_nil_iff (rules : List Rule) (sts : FastState) (pending : List Call) (c : Call) :
    explainFastWithPending rules sts pending c = [] ↔ checkFastWithPending rules sts pending c = true := by
  simp [explainFastWithPending, checkFastWithPending, List.all_eq_true, List.filter_eq_nil_iff]

/-- 推论：基于全量日志重放后的 `explainFast` 无违约 ⟺ 全量规范 `allowed` 放行。 -/
theorem explainFast_replay_iff_allowed (rules : List Rule) (hist : List Event) (c : Call) :
    explainFast rules (replayFast rules hist) c = [] ↔ allowed rules hist c = true := by
  rw [explainFast_nil_iff, checkFast_eq_allowed]

/-- 生成极简的抗上下文压缩确定性状态摘要（可回注到模型上下文，对抗遗忘与幻觉）。 -/
def summarizeFastState (rules : List Rule) (sts : FastState) : List String :=
  (rules.zip sts).filterMap fun (r, st) =>
    match r.kind, st with
    | .workflow _ _ _, .wf cur =>
      some s!"{r.id}: state={cur}"
    | .forbidAfter _ _ _, .flag true =>
      some s!"{r.id}: ACTIVE(restricted)"
    | .requireSince _ _ none _ false, .flag true =>
      some s!"{r.id}: ready"
    | .requireSince _ _ none _ true, .count n =>
      if n > 0 then some s!"{r.id}: credits={n}" else none
    | .requireSince _ _ (some _) _ false, .valSet xs =>
      if xs.isEmpty then none else some s!"{r.id}: valid={renderVals xs}"
    | .requireSince _ _ (some _) _ true, .valBag xs =>
      if xs.isEmpty then none else some s!"{r.id}: credits={renderVals xs}"
    | .limit _ maxCount .total _, .count n =>
      if n > 0 then some s!"{r.id}: {n}/{maxCount}" else none
    | .limit _ maxCount (.distinctBy _) _, .valSet xs =>
      if xs.isEmpty then none else some s!"{r.id}: {xs.length}/{maxCount} distinct"
    | .limit _ maxCount (.consecutiveSame _) _, .streak (some v) n =>
      if n >= 2 then some s!"{r.id}: streak({v.render})={n}/{maxCount}" else none
    | _, _ => none

/-! ## 7. 静态规则一致性审计 (`auditRules`) -/

structure AuditFinding where
  severity : String
  code     : String
  ruleId   : String
  message  : String
  deriving DecidableEq, Repr

private def findDupIds : List Rule → List String → List String
  | [], _ => []
  | r :: rest, seen =>
    if seen.contains r.id then r.id :: findDupIds rest seen
    else findDupIds rest (r.id :: seen)

def auditRules (rules : List Rule) : List AuditFinding :=
  let emptyIds := rules.filterMap fun r =>
    if r.id.isEmpty then
      some { severity := "error", code := "emptyRuleId", ruleId := "", message := "Rule has an empty id." }
    else none
  let dupIds := (findDupIds rules []).map fun d =>
    { severity := "error", code := "duplicateRuleId", ruleId := d, message := s!"Duplicate protocol rule id '{d}'." }
  let perRule := rules.foldl (fun acc r =>
    let fs := match r.kind with
      | .deny target =>
        if target.tools.isEmpty && target.pred == .tt then
          [{ severity := "warning", code := "overbroadDeny", ruleId := r.id,
             message := s!"Rule '{r.id}' denies EVERY tool call unconditionally." }]
        else []
      | .limit _ maxCount _ _ =>
        if maxCount == 0 then
          [{ severity := "error", code := "zeroLimit", ruleId := r.id,
             message := s!"Limit rule '{r.id}' has maxCount=0 (blocks all matching calls)." }]
        else []
      | .workflow initial transitions forbidInState =>
        let knownStates := initial :: transitions.map (·.toState)
        forbidInState.filterMap fun (stName, _) =>
          if stName != "*" && !knownStates.contains stName then
            some { severity := "warning", code := "unreachableWorkflowState", ruleId := r.id,
                   message := s!"Workflow rule '{r.id}' forbids calls in unreachable state '{stName}'." }
          else none
      | .requireSince target need _ _ _ =>
        -- Warn if a deny rule unconditionally blocks the exact `need` tool with empty pred
        let blockedNeed := rules.any fun other =>
          match other.kind with
          | .deny dPat =>
            dPat.pred == .tt && !need.tools.isEmpty &&
            need.tools.all (fun nt => matchesTool dPat.tools nt)
          | _ => false
        let w1 := if blockedNeed then
          [{ severity := "error", code := "deadlockedPrerequisite", ruleId := r.id,
             message := s!"Rule '{r.id}' requires '{renderTools need.tools}', which is unconditionally denied by another rule." }]
          else []
        let w2 := if target.tools.isEmpty && target.pred == .tt then
          [{ severity := "warning", code := "overbroadRequireTarget", ruleId := r.id,
             message := s!"Rule '{r.id}' applies to EVERY tool call (including its own prerequisite '{renderTools need.tools}')." }]
          else []
        w1 ++ w2
      | .forbidAfter _ _ _ => []
    acc ++ fs
  ) []
  emptyIds ++ dupIds ++ perRule

/-! ## 8. 官方通用规则预设包（编译为同一套通用 `Rule` IR） -/

private def singlePresetRules (name : String) : Except String (List Rule) :=
  match name with
  | "coding/read-before-edit" =>
    .ok [{
      id := "coding:read-before-edit"
      kind := .requireSince
        { tools := ["Edit", "MultiEdit", "Write"] }
        { tools := ["Read"] }
        (some { earlierField := .arg "path", targetArg := "path", invalidateField := some (.arg "path") })
        (some { tools := ["$host:file_changed"] })
        false
      message := some "Read existing files before editing them (re-read if modified externally)."
    }]
  | "work/verifier-gate" =>
    .ok [{
      id := "work:verifier-gate"
      kind := .requireSince
        { tools := ["deploy", "publish", "release"] }
        { tools := ["verify_quality"], pred := .atom (.eq (.out "verdict") (.str "pass")) }
        none
        (some { tools := ["Edit", "MultiEdit", "Write"] })
        false
      message := some "Quality verifier must return verdict='pass' after the latest edit before deploy/publish/release."
    }]
  | "coding/test-before-push" =>
    .ok [{
      id := "coding:test-before-push"
      kind := .requireSince
        { tools := ["git_push"] }
        { tools := ["$host:test_pass"] }
        none
        (some { tools := ["Edit", "MultiEdit", "Write", "Delete"] })
        false
      message := some "Verified tests must pass after the latest code edit before pushing."
    }]
  | "coding/anti-loop" =>
    .ok [{
      id := "coding:anti-loop"
      kind := .limit
        { tools := ["Edit", "MultiEdit", "Write"] }
        5 (.consecutiveSame "path")
        (some { tools := ["$host:reset_loop"] })
      message := some "Anti-loop circuit breaker (max 5 consecutive edits to the same file)."
    }]
  | "coding/blast-radius" =>
    .ok [{
      id := "coding:blast-radius"
      kind := .limit
        { tools := ["Edit", "MultiEdit", "Write", "Delete"] }
        15 (.distinctBy "path")
        none
      message := some "Blast-radius limit (max 15 distinct files modified per session)."
    }]
  | "net/secret-taint" =>
    .ok [{
      id := "net:secret-taint"
      kind := .forbidAfter
        { tools := ["Read"],
          pred := .or (.atom (.endsWith (.arg "path") ".env"))
                      (.or (.atom (.contains (.arg "path") ".env."))
                           (.or (.atom (.endsWith (.arg "path") "id_rsa"))
                                (.or (.atom (.endsWith (.arg "path") "id_ed25519"))
                                     (.atom (.endsWith (.arg "path") "credentials.json"))))) }
        { tools := ["WebFetch", "http_fetch", "http_request", "fetch"] }
        (some { tools := ["$host:declassify"] })
      message := some "Network egress blocked after reading secrets."
    }]
  | "browser/own-page" =>
    .ok [{
      id := "browser:own-page"
      kind := .requireSince
        { tools := ["navigate_page", "click", "fill", "fill_form", "type_text", "hover", "drag", "press_key", "select_page", "evaluate_script"] }
        { tools := ["new_page"] }
        (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
        (some { tools := ["close_page"] })
        false
      message := some "Browser agent may only interact with active pages it opened via new_page."
    }]
  | "work/draft-before-send" =>
    .ok [{
      id := "work:draft-before-send"
      kind := .requireSince
        { tools := ["send_email", "send_message"] }
        { tools := ["create_draft"] }
        (some { earlierField := .out "draftId", targetArg := "draftId" })
        none true
      message := some "Create a draft before sending; each draft may be sent at most once."
    }]
  | other =>
    .error s!"Unknown protocol preset '{other}'. Available: coding/read-before-edit, coding/test-before-push, coding/anti-loop, coding/blast-radius, coding/strict-pack, net/secret-taint, browser/own-page, work/draft-before-send, work/verifier-gate"

def presetRules (name : String) : Except String (List Rule) :=
  match name with
  | "coding/strict-pack" => do
    let r1 ← singlePresetRules "coding/read-before-edit"
    let r2 ← singlePresetRules "coding/test-before-push"
    let r3 ← singlePresetRules "coding/anti-loop"
    let r4 ← singlePresetRules "coding/blast-radius"
    let r5 ← singlePresetRules "net/secret-taint"
    pure (r1 ++ r2 ++ r3 ++ r4 ++ r5)
  | other => singlePresetRules other

/-! ## 9. 编译期自检用例 (`#guard`) -/

private def mkEv (tool : String) (args : Fields) (ok : Bool := true) (out : Fields := []) : Event :=
  ⟨⟨tool, args⟩, ok, out⟩

private def pArgs (p : String) : Fields := [("path", .str p)]

-- 1) Coding: 改前先看 + 失败不算 + 改后重测（Since 失效）
private def testCodingRules : List Rule :=
  [ { id := "read-before-edit",
      kind := .requireSince { tools := ["Edit"] } { tools := ["Read"] }
        (some { earlierField := .arg "path", targetArg := "path" }) none false },
    { id := "test-before-push",
      kind := .requireSince { tools := ["git_push"] } { tools := ["$host:test_pass"] }
        none (some { tools := ["Edit"] }) false } ]

#guard allowed testCodingRules [] ⟨"Edit", pArgs "src/a.rs"⟩ == false
#guard allowed testCodingRules [mkEv "Read" (pArgs "src/a.rs")] ⟨"Edit", pArgs "src/a.rs"⟩ == true
#guard allowed testCodingRules [mkEv "Read" (pArgs "src/a.rs") false] ⟨"Edit", pArgs "src/a.rs"⟩ == false
-- 测试通过后允许 push，但一旦又改了代码，旧测试失效，push 再次被拦！
#guard allowed testCodingRules [mkEv "$host:test_pass" []] ⟨"git_push", []⟩ == true
#guard allowed testCodingRules [mkEv "Edit" (pArgs "src/a.rs"), mkEv "$host:test_pass" []] ⟨"git_push", []⟩ == false
#guard checkFast testCodingRules (replayFast testCodingRules [mkEv "Edit" (pArgs "src/a.rs"), mkEv "$host:test_pass" []]) ⟨"git_push", []⟩ == false

-- 2) Browser: 新开页面 7 才能操作 7，关闭 7 后不能再操作 7，但 8 仍可操作！
private def testBrowserRule : Rule :=
  { id := "own-page",
    kind := .requireSince
      { tools := ["navigate_page", "click"] }
      { tools := ["new_page"] }
      (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
      (some { tools := ["close_page"] })
      false }

private def bHist : List Event :=
  [ mkEv "close_page" [("pageId", .num 7)],
    mkEv "new_page" [] true [("pageId", .num 8)],
    mkEv "new_page" [] true [("pageId", .num 7)] ]

#guard allowed [testBrowserRule] bHist ⟨"navigate_page", [("pageId", .num 7)]⟩ == false
#guard allowed [testBrowserRule] bHist ⟨"navigate_page", [("pageId", .num 8)]⟩ == true
#guard checkFast [testBrowserRule] (replayFast [testBrowserRule] bHist) ⟨"navigate_page", [("pageId", .num 7)]⟩ == false
#guard checkFast [testBrowserRule] (replayFast [testBrowserRule] bHist) ⟨"navigate_page", [("pageId", .num 8)]⟩ == true

-- 3) Single-use consume: 草稿只能发一次！
private def testDraftRule : Rule :=
  { id := "draft-once",
    kind := .requireSince { tools := ["send_email"] } { tools := ["create_draft"] }
      (some { earlierField := .out "draftId", targetArg := "draftId" }) none true }

private def dHist1 : List Event := [mkEv "create_draft" [] true [("draftId", .str "d1")]]
private def dHist2 : List Event := [mkEv "send_email" [("draftId", .str "d1")], mkEv "create_draft" [] true [("draftId", .str "d1")]]

#guard allowed [testDraftRule] dHist1 ⟨"send_email", [("draftId", .str "d1")]⟩ == true
#guard allowed [testDraftRule] dHist2 ⟨"send_email", [("draftId", .str "d1")]⟩ == false
#guard checkFast [testDraftRule] (replayFast [testDraftRule] dHist2) ⟨"send_email", [("draftId", .str "d1")]⟩ == false

-- 4) Workflow + Limit + ForbidAfter
private def testWfRule : Rule :=
  { id := "wf",
    kind := .workflow "explore"
      [{ fromState := "explore", onEvent := { tools := ["$host:phase"], pred := .atom (.eq (.arg "phase") (.str "implement")) }, toState := "implement" }]
      [("explore", { tools := ["Edit"] })] }

#guard allowed [testWfRule] [] ⟨"Edit", pArgs "a.rs"⟩ == false
#guard allowed [testWfRule] [mkEv "$host:phase" [("phase", .str "implement")]] ⟨"Edit", pArgs "a.rs"⟩ == true

end AgentGuard.Protocol
