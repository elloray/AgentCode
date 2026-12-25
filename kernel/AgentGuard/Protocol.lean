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

/-- 模型发起的工具调用（调用前可见；`ts` 为宿主提供的单调/Unix 秒级时间戳，缺省为 0）。 -/
structure Call where
  tool : String
  args : Fields
  ts   : Nat := 0
  deriving DecidableEq, Repr

/-- 已执行完毕并提交进日志的事件（`ok = false` 表示执行失败；`ts` 为提交秒级时间戳）。 -/
structure Event where
  call : Call
  ok   : Bool
  out  : Fields
  ts   : Nat := 0
  deriving DecidableEq, Repr

/-- 单个原子字段引用（用于组成复合绑定）。 -/
inductive AtomicField where
  | arg (key : String)
  | out (key : String)
  deriving DecidableEq, Repr

def AtomicField.render : AtomicField → String
  | .arg k => s!"argument '{k}'"
  | .out k => s!"result field '{k}'"

/-- 引用调用参数、执行返回值字段，或多字段复合键（如 `(tenantId, docId)`）。 -/
inductive Field where
  | arg (key : String)
  | out (key : String)
  | composite (fields : List AtomicField)
  deriving DecidableEq, Repr

def Field.render : Field → String
  | .arg k => s!"argument '{k}'"
  | .out k => s!"result field '{k}'"
  | .composite fs => "(" ++ String.intercalate ", " (fs.map AtomicField.render) ++ ")"

/-- 无碰撞复合标量编码：将多字段值列表单射编码为 `Val`（单值退化为自身）。 -/
def encodeValTag : Val → String
  | .str s => s!"s:{s.length}:{s}"
  | .num n => s!"n:{n}"
  | .bool b => if b then "b:1" else "b:0"

def encodeCompositeVal : List Val → Val
  | [v] => v
  | vs => .str ("⟨" ++ String.intercalate "," (vs.map encodeValTag) ++ "⟩")

def Event.getAtomic (e : Event) : AtomicField → Option Val
  | .arg k => e.call.args.lookup k
  | .out k => e.out.lookup k

def Event.get (e : Event) : Field → Option Val
  | .arg k => e.call.args.lookup k
  | .out k => e.out.lookup k
  | .composite fs => (fs.mapM e.getAtomic).map encodeCompositeVal

def Call.asEvent (c : Call) : Event :=
  { call := c, ok := true, out := [], ts := c.ts }

/-- 判断带 TTL 时效的前置证据在 `nowTs` 时刻是否仍新鲜（回拨/未来伪造时间戳一律 fail-closed）。 -/
def isFresh (ttlOpt : Option Nat) (evTs nowTs : Nat) : Bool :=
  match ttlOpt with
  | none => true
  | some ttl => decide (evTs ≤ nowTs ∧ nowTs - evTs ≤ ttl)

/-- 从调用参数提取非负整数（用于 `sumOf` 聚合预算；缺失或负数返回 `none` 触发 fail-closed）。 -/
def callNumNat (c : Call) (k : String) : Option Nat :=
  match c.args.lookup k with
  | some (.num n) => if n >= 0 then some n.toNat else none
  | _ => none

/-- 线性时间多通配符（`*`）切分与匹配，支持 `"src/*/secret*.ts"`、`"https://*.internal/*"` 等模式。 -/
def splitStar : List Char → List (List Char)
  | [] => [[]]
  | c :: rest =>
    if c == '*' then [] :: splitStar rest
    else
      match splitStar rest with
      | [] => [[c]]
      | hd :: tl => (c :: hd) :: tl

def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], s => some s
  | _, [] => none
  | p :: ps, c :: cs => if p == c then stripPrefixChars ps cs else none

def dropAfterSub (sub : List Char) : List Char → Option (List Char)
  | [] => stripPrefixChars sub []
  | c :: cs =>
    match stripPrefixChars sub (c :: cs) with
    | some rem => some rem
    | none => dropAfterSub sub cs

def matchStarTail : List (List Char) → List Char → Bool
  | [], _ => true
  | [last], s => s.length >= last.length && s.drop (s.length - last.length) == last
  | seg :: rest, s =>
    match dropAfterSub seg s with
    | some rem => matchStarTail rest rem
    | none => false

def globMatchMulti (pat s : List Char) : Bool :=
  match splitStar pat with
  | [] => s.isEmpty
  | [exact] => exact == s
  | first :: rest =>
    match stripPrefixChars first s with
    | some rem => matchStarTail rest rem
    | none => false

theorem globMatchMulti_star (s : List Char) : globMatchMulti ['*'] s = true := by
  simp [globMatchMulti, splitStar, stripPrefixChars, matchStarTail]

/-- 原子字段谓词。 -/
inductive AtomPred where
  | eq (field : Field) (val : Val)
  | ne (field : Field) (val : Val)
  | startsWith (field : Field) (pre : String)
  | endsWith (field : Field) (suf : String)
  | contains (field : Field) (sub : String)
  | matches (field : Field) (pat : String)
  | inList (field : Field) (vals : List Val)
  | gt (field : Field) (n : Int)
  | ge (field : Field) (n : Int)
  | lt (field : Field) (n : Int)
  | le (field : Field) (n : Int)
  | existsKey (field : Field)
  | distinct (fields : List AtomicField)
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
  | .matches f pat =>
    match e.get f with
    | some (.str s) => globMatchMulti pat.toList s.toList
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
  | .distinct fields =>
    match fields.mapM e.getAtomic with
    | none => false
    | some ids => decide (2 ≤ ids.length) &&
      ids.all (fun v => match v with
        | .str s => !s.isEmpty && s.toList.all (fun c => !c.isWhitespace)
        | _ => false) && decide ids.Nodup

theorem distinct_requires_all_identities (e : Event) (fs : List AtomicField)
    (h : evalAtom e (.distinct fs) = true) :
    ∃ ids, fs.mapM e.getAtomic = some ids ∧ ids.Nodup ∧ 2 ≤ ids.length := by
  simp only [evalAtom] at h
  split at h
  · contradiction
  · rename_i ids heq
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨ids, heq, h.2, h.1.1⟩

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

/-- 零回溯工具名通配符匹配：支持精确匹配、`*`、`prefix*`、`*suffix` 及 `prefix*suffix`。 -/
def globMatchChars : List Char → List Char → Bool
  | [], [] => true
  | [], _ :: _ => false
  | c :: ps, s =>
    if c == '*' then
      if ps.isEmpty then true
      else s.length >= ps.length && (s.drop (s.length - ps.length)) == ps
    else
      match s with
      | [] => false
      | sc :: ss => c == sc && globMatchChars ps ss

def matchesToolPat (pat tool : String) : Bool :=
  if pat == "*" then true
  else globMatchMulti pat.toList tool.toList

def matchesTool (tools : List String) (tool : String) : Bool :=
  tools.isEmpty || tools.any (fun p => matchesToolPat p tool)

theorem globMatchChars_self (cs : List Char) : globMatchChars cs cs = true := by
  induction cs with
  | nil => rfl
  | cons c rest ih =>
    unfold globMatchChars
    by_cases hc : (c == '*') = true
    · simp only [hc, ↓reduceIte]
      cases rest with
      | nil => rfl
      | cons r rs => simp
    · simp only [hc, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.true_and]
      exact ih

theorem matchesTool_wildcard (tool : String) : matchesTool ["*"] tool = true := by
  simp [matchesTool, matchesToolPat]

theorem globMatchChars_prefix_star (pfx suf : List Char) (hno : '*' ∉ pfx) :
    globMatchChars (pfx ++ ['*']) (pfx ++ suf) = true := by
  induction pfx with
  | nil => simp [globMatchChars]
  | cons c rest ih =>
    have hcNe : c ≠ '*' := fun h => hno (h ▸ List.mem_cons_self)
    have hc : (c == '*') = false := beq_false_of_ne hcNe
    have hr : '*' ∉ rest := fun h => hno (List.mem_cons_of_mem c h)
    simp only [List.cons_append, globMatchChars, hc, Bool.false_eq_true, ↓reduceIte,
      beq_self_eq_true, Bool.true_and]
    exact ih hr

def matchesEvent (pat : Pattern) (e : Event) : Bool :=
  (!pat.requireOk || e.ok) && matchesTool pat.tools e.call.tool && evalPred e pat.pred

def matchesCall (pat : Pattern) (c : Call) : Bool :=
  matchesTool pat.tools c.tool && evalPred c.asEvent pat.pred

/-! ## 2. 六类通用规则代数 (Universal Rule Algebra) -/

/-- 参数/返回值绑定：把前置事件的 `earlierField` 与目标调用的参数 `targetArg`（或复合 `targetFields`）绑定为同一值。
    若配置了 `invalidatedBy`，`invalidateField` 指定失效事件里提取绑定值的字段（留空则按全局失效）。 -/
structure Binding where
  earlierField    : Field
  targetArg       : String
  invalidateField : Option Field := none
  targetFields    : List String := []
  deriving DecidableEq, Repr

/-- 从目标调用提取绑定值（单字段时退化为 `c.args.lookup b.targetArg`，复合绑定时单射编码全部字段）。 -/
def Binding.getTarget (b : Binding) (c : Call) : Option Val :=
  match b.targetFields with
  | [] => c.args.lookup b.targetArg
  | ks => (ks.mapM (fun k => c.args.lookup k)).map encodeCompositeVal

def Binding.renderTarget (b : Binding) : String :=
  match b.targetFields with
  | [] => b.targetArg
  | ks => "(" ++ String.intercalate ", " ks ++ ")"

/-- `limit` 规则的计数 / 聚合模式。 -/
inductive LimitMode where
  | total
  | totalPer (scopeKey : String)
  | distinctBy (argKey : String)
  | consecutiveSame (argKey : String)
  | sumOf (argKey : String)
  | sumOfPer (argKey : String) (scopeKey : String)
  deriving DecidableEq, Repr

/-- 工作流状态转移：在 `fromState`（或 `"*"` 任意状态）遇到匹配 `onEvent` 的成功事件后转入 `toState`。 -/
structure WorkflowTransition where
  fromState : String
  onEvent   : Pattern
  toState   : String
  deriving DecidableEq, Repr

/-- 通用规则的 6 种语义原语。 -/
inductive RuleKind where
  /-- 1. 带失效、可选单次消费与可选 TTL 时效的前置依赖（Past-LTL Since + Binding + Freshness）。 -/
  | requireSince
      (target        : Pattern)
      (need          : Pattern)
      (bind          : Option Binding := none)
      (invalidatedBy : Option Pattern := none)
      (consumeOnce   : Bool := false)
      (validForSecs  : Option Nat := none)
  /-- 2. 因果禁忌 / 泛化污点隔离（`trigger` 发生后禁止 `forbidden`，可选按字段绑定隔离与受信任解除）。 -/
  | forbidAfter
      (trigger   : Pattern)
      (forbidden : Pattern)
      (clearedBy : Option Pattern := none)
      (bind      : Option Binding := none)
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
  /-- 6. 终态义务 / 闭环门禁（Obligation / Liveness-at-Stop）：
      一旦发生 `trigger`（可选按字段 `bind` 追踪每个打开的资源/实例），
      在对应的 `fulfill` 发生前，禁止任何匹配 `gate`（如 `$lifecycle:stop`）的调用。 -/
  | obligate
      (trigger : Pattern)
      (fulfill : Pattern)
      (gate    : Pattern)
      (bind    : Option Binding := none)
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
  matchesEvent target e && b.getTarget e.call == some v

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

/-- 在带 TTL 的无绑定单次消费袋中移除一条对 `nowTs` 仍新鲜（或最旧）的凭证。 -/
def removeOneFreshTs (ttl nowTs : Nat) : List Nat → List Nat
  | [] => []
  | t :: rest => if isFresh (some ttl) t nowTs then rest else t :: removeOneFreshTs ttl nowTs rest

/-- 在带 TTL 的绑定单次消费袋中移除一条匹配 `v` 且新鲜的凭证。 -/
def removeOneFreshValTs (ttl nowTs : Nat) (v : Val) : List (Val × Nat) → List (Val × Nat)
  | [] => []
  | (w, t) :: rest =>
    if w == v && isFresh (some ttl) t nowTs then rest else (w, t) :: removeOneFreshValTs ttl nowTs v rest

def upsertValTs (v : Val) (t : Nat) (xs : List (Val × Nat)) : List (Val × Nat) :=
  (v, t) :: xs.filter (fun p => p.1 != v)

def removeValTs (v : Val) (xs : List (Val × Nat)) : List (Val × Nat) :=
  xs.filter (fun p => p.1 != v)

/-- 规范语义 1e：带 TTL、无绑定、非消费 `requireSince`（最近一次有效证据的时间戳）。 -/
def specSinceLatestTs (need : Pattern) (invOpt : Option Pattern) : List Event → Option Nat
  | [] => none
  | e :: older =>
    if isUnboundInvalid invOpt e then none
    else if matchesEvent need e then some e.ts
    else specSinceLatestTs need invOpt older

/-- 带 TTL、无绑定、单次消费单步迁移（Spec 与 Fast 共用同一纯函数）。 -/
def stepTimedTsBag (target need : Pattern) (invOpt : Option Pattern) (ttl : Nat)
    (prev : List Nat) (e : Event) : List Nat :=
  if isUnboundInvalid invOpt e then []
  else
    let added := if matchesEvent need e then e.ts :: prev else prev
    if matchesEvent target e then removeOneFreshTs ttl e.ts added else added

def specSinceTimedBag (target need : Pattern) (invOpt : Option Pattern) (ttl : Nat) :
    List Event → List Nat
  | [] => []
  | e :: older => stepTimedTsBag target need invOpt ttl (specSinceTimedBag target need invOpt ttl older) e

/-- 规范语义 1f：带 TTL、有绑定、非消费 `requireSince`（绑定值 `v` 最近一次有效证据时间戳）。 -/
def specSinceBoundLatestTs (need : Pattern) (b : Binding) (invOpt : Option Pattern) (v : Val) :
    List Event → Option Nat
  | [] => none
  | e :: older =>
    if isBoundInvalid invOpt b v e then none
    else if isBoundWitness need b v e then some e.ts
    else specSinceBoundLatestTs need b invOpt v older

/-- 带 TTL、有绑定、单次消费单步迁移（Spec 与 Fast 共用同一纯函数）。 -/
def stepTimedValTsBag (target need : Pattern) (b : Binding) (invOpt : Option Pattern) (ttl : Nat)
    (prev : List (Val × Nat)) (e : Event) : List (Val × Nat) :=
  match invOpt with
  | some inv =>
    if matchesEvent inv e && b.invalidateField.isNone then []
    else
      let afterInv :=
        if !matchesEvent inv e then prev
        else match b.invalidateField with
          | none => []
          | some f => match e.get f with | some w => removeValTs w prev | none => prev
      let afterAdd :=
        if matchesEvent need e then
          match e.get b.earlierField with
          | some w => if isBoundInvalid invOpt b w e then afterInv else (w, e.ts) :: afterInv
          | none => afterInv
        else afterInv
      if matchesEvent target e then
        match b.getTarget e.call with
        | some w => if isBoundInvalid invOpt b w e then afterAdd else removeOneFreshValTs ttl e.ts w afterAdd
        | none => afterAdd
      else afterAdd
  | none =>
    let afterAdd :=
      if matchesEvent need e then
        match e.get b.earlierField with
        | some w => (w, e.ts) :: prev
        | none => prev
      else prev
    if matchesEvent target e then
      match b.getTarget e.call with
      | some w => removeOneFreshValTs ttl e.ts w afterAdd
      | none => afterAdd
    else afterAdd

def specSinceBoundTimedBag (target need : Pattern) (b : Binding) (invOpt : Option Pattern) (ttl : Nat) :
    List Event → List (Val × Nat)
  | [] => []
  | e :: older =>
    stepTimedValTsBag target need b invOpt ttl (specSinceBoundTimedBag target need b invOpt ttl older) e

/-- 规范语义 2a：`forbidAfter` 无绑定禁忌当前是否处于激活态。 -/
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

/-- 规范语义 2b：`forbidAfter` 字段绑定禁忌（按实体/页签/租户值 `v` 精准隔离）。 -/
def specForbidBoundActive (trigger : Pattern) (b : Binding) (clearedBy : Option Pattern) (v : Val) :
    List Event → Bool
  | [] => false
  | e :: older =>
    if isBoundInvalid clearedBy b v e then false
    else if isBoundWitness trigger b v e then true
    else specForbidBoundActive trigger b clearedBy v older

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

/-- 规范语义 4d：`limit` 数值聚合上限（`sumOf argKey`，累计非负数值字段总和）。 -/
def specLimitSum (target : Pattern) (argKey : String) (resetBy : Option Pattern) : List Event → Nat
  | [] => 0
  | e :: older =>
    if isUnboundInvalid resetBy e then 0
    else specLimitSum target argKey resetBy older +
      (if matchesEvent target e then (callNumNat e.call argKey).getD 0 else 0)

/-- 规范语义 4e：`limit` 按维度分组总次数上限（`totalPer scopeKey`）。 -/
def specLimitTotalPer (target : Pattern) (scopeKey : String) (resetBy : Option Pattern)
    (sv : Val) : List Event → Nat
  | [] => 0
  | e :: older =>
    if isUnboundInvalid resetBy e then 0
    else specLimitTotalPer target scopeKey resetBy sv older +
      (if matchesEvent target e && e.call.args.lookup scopeKey == some sv then 1 else 0)

/-- 规范语义 4f：`limit` 按维度分组数值聚合上限（`sumOfPer argKey scopeKey`）。 -/
def specLimitSumPer (target : Pattern) (argKey scopeKey : String) (resetBy : Option Pattern)
    (sv : Val) : List Event → Nat
  | [] => 0
  | e :: older =>
    if isUnboundInvalid resetBy e then 0
    else specLimitSumPer target argKey scopeKey resetBy sv older +
      (if matchesEvent target e && e.call.args.lookup scopeKey == some sv
       then (callNumNat e.call argKey).getD 0 else 0)

/-- 规范语义 5a：`obligate` 无绑定终态义务当前是否尚未履约（有待办）。 -/
def specObligatePending (trigger fulfill : Pattern) : List Event → Bool
  | [] => false
  | e :: older =>
    if matchesEvent fulfill e then false
    else if matchesEvent trigger e then true
    else specObligatePending trigger fulfill older

/-- 规范语义 5b：`obligate` 字段绑定终态义务当前尚未履约的活跃资源列表（如未关闭的浏览器页签）。 -/
def stepObligateBound (trigger fulfill : Pattern) (b : Binding) (prev : List Val) (e : Event) : List Val :=
  let afterAdd :=
    if matchesEvent trigger e then
      match e.get b.earlierField with
      | some w => insertUnique w prev
      | none => prev
    else prev
  if !matchesEvent fulfill e then afterAdd
  else
    match b.invalidateField with
    | none => []
    | some f =>
      match e.get f with
      | some w => removeAll w afterAdd
      | none => afterAdd

def specObligateBoundPending (trigger fulfill : Pattern) (b : Binding) : List Event → List Val
  | [] => []
  | e :: older => stepObligateBound trigger fulfill b (specObligateBoundPending trigger fulfill b older) e

/-- 单条规则的参考检查器（全量日志规范）。 -/
def check (r : Rule) (hist : List Event) (c : Call) : Bool :=
  match r.kind with
  | .requireSince target need bindOpt invOpt consumeOnce ttlOpt =>
    if !matchesCall target c then true
    else
      match ttlOpt with
      | none =>
        match bindOpt with
        | none =>
          if consumeOnce then specSinceCount target need invOpt hist > 0
          else specSinceFlag need invOpt hist
        | some b =>
          match b.getTarget c with
          | none => false
          | some v =>
            if consumeOnce then specSinceBoundCount target need b invOpt v hist > 0
            else specSinceBoundFlag need b invOpt v hist
      | some ttl =>
        match bindOpt with
        | none =>
          if consumeOnce then
            (specSinceTimedBag target need invOpt ttl hist).any (fun t => isFresh (some ttl) t c.ts)
          else
            match specSinceLatestTs need invOpt hist with
            | some t => isFresh (some ttl) t c.ts
            | none => false
        | some b =>
          match b.getTarget c with
          | none => false
          | some v =>
            if consumeOnce then
              (specSinceBoundTimedBag target need b invOpt ttl hist).any
                (fun (w, t) => w == v && isFresh (some ttl) t c.ts)
            else
              match specSinceBoundLatestTs need b invOpt v hist with
              | some t => isFresh (some ttl) t c.ts
              | none => false
  | .forbidAfter trigger forbidden clearedBy bindOpt =>
    if !matchesCall forbidden c then true
    else
      match bindOpt with
      | none => !specForbidActive trigger clearedBy hist
      | some b =>
        match b.getTarget c with
        | none => false
        | some v => !specForbidBoundActive trigger b clearedBy v hist
  | .workflow initial transitions forbidInState =>
    let cur := specWfState initial transitions hist
    !(forbidInState.any fun (st, pat) => (st == "*" || st == cur) && matchesCall pat c)
  | .limit target maxCount mode resetBy =>
    if !matchesCall target c then true
    else
      match mode with
      | .total => specLimitTotal target resetBy hist < maxCount
      | .totalPer sk =>
        match c.args.lookup sk with
        | some sv => specLimitTotalPer target sk resetBy sv hist < maxCount
        | none => false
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
      | .sumOf k =>
        match callNumNat c k with
        | some amt => specLimitSum target k resetBy hist + amt ≤ maxCount
        | none => false
      | .sumOfPer ak sk =>
        match callNumNat c ak, c.args.lookup sk with
        | some amt, some sv => specLimitSumPer target ak sk resetBy sv hist + amt ≤ maxCount
        | _, _ => false
  | .deny target =>
    !matchesCall target c
  | .obligate trigger fulfill gate bindOpt =>
    if !matchesCall gate c then true
    else
      match bindOpt with
      | none => !specObligatePending trigger fulfill hist
      | some b => (specObligateBoundPending trigger fulfill b hist).isEmpty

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
    check ⟨id, .forbidAfter trigger forbidden clearedBy none, msg⟩ (pre ++ trig :: post) c = false := by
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

/-- 定理 P3b（`forbidAfter` 字段绑定实体级污点隔离可靠性，零 `sorry`）：
    若历史上对实体 `v` 触发了 `trigger`（且自身及后续事件未对该实体解除），
    则携带 `b.targetArg = v` 且匹配 `forbidden` 的调用必被拦截。 -/
theorem forbidAfter_bound_blocks_after_trigger (id : String) (msg : Option String)
    (trigger forbidden : Pattern) (clearedBy : Option Pattern) (b : Binding)
    (v : Val) (pre : List Event) (trig : Event) (post : List Event) (c : Call)
    (htrig : matchesEvent trigger trig = true)
    (hval : trig.get b.earlierField = some v)
    (hnotClearTrig : isBoundInvalid clearedBy b v trig = false)
    (hnoClear : ∀ x ∈ pre, isBoundInvalid clearedBy b v x = false)
    (hforb : matchesCall forbidden c = true)
    (hcarg : b.getTarget c = some v) :
    check ⟨id, .forbidAfter trigger forbidden clearedBy (some b), msg⟩ (pre ++ trig :: post) c = false := by
  have hact : specForbidBoundActive trigger b clearedBy v (pre ++ trig :: post) = true := by
    induction pre with
    | nil =>
      simp only [List.nil_append, specForbidBoundActive, hnotClearTrig, Bool.false_eq_true, ↓reduceIte]
      have hw : isBoundWitness trigger b v trig = true := by
        simp [isBoundWitness, htrig, hval]
      simp [hw]
    | cons hd tl ih =>
      simp only [List.cons_append, specForbidBoundActive]
      have hhd : isBoundInvalid clearedBy b v hd = false := hnoClear hd List.mem_cons_self
      simp only [hhd, Bool.false_eq_true, ↓reduceIte]
      by_cases hw : isBoundWitness trigger b v hd = true
      · simp [hw]
      · simp [hw, ih (fun x hx => hnoClear x (List.mem_cons_of_mem _ hx))]
  simp [check, hforb, hcarg, hact]

/-- 定理 P4（`deny` 无条件护栏可靠性）：匹配 `deny` 规则的调用绝不会被放行。 -/
theorem deny_rule_blocks (id : String) (msg : Option String) (target : Pattern)
    (hist : List Event) (c : Call) (hm : matchesCall target c = true) :
    check ⟨id, .deny target, msg⟩ hist c = false := by
  simp [check, hm]

/-- 定理 P8（`obligate` 无绑定终态义务闭环定理，零 `sorry`）：
    若历史上触发了义务事件 `trig`（且自身及后续事件均未履约 `fulfill`），
    则任何终态门禁调用 `c`（如 `$lifecycle:stop`）数学上必被拦截！ -/
theorem obligate_blocks_unfulfilled (id : String) (msg : Option String)
    (trigger fulfill gate : Pattern)
    (pre : List Event) (trig : Event) (post : List Event) (c : Call)
    (htrig : matchesEvent trigger trig = true)
    (hnotFulTrig : matchesEvent fulfill trig = false)
    (hnoFul : ∀ x ∈ pre, matchesEvent fulfill x = false)
    (hgate : matchesCall gate c = true) :
    check ⟨id, .obligate trigger fulfill gate none, msg⟩ (pre ++ trig :: post) c = false := by
  have hpend : specObligatePending trigger fulfill (pre ++ trig :: post) = true := by
    induction pre with
    | nil => simp [specObligatePending, hnotFulTrig, htrig]
    | cons hd tl ih =>
      simp only [List.cons_append, specObligatePending]
      have hhd : matchesEvent fulfill hd = false := hnoFul hd List.mem_cons_self
      simp only [hhd, Bool.false_eq_true, ↓reduceIte]
      by_cases hmt : matchesEvent trigger hd = true
      · simp [hmt]
      · simp [hmt, ih (fun x hx => hnoFul x (List.mem_cons_of_mem _ hx))]
  simp [check, hgate, hpend]

/-- 定理 P5（`sumOf` 缺失/负数 fail-closed 定理）：对 `sumOf` 聚合预算规则，缺失数值参数或传入负数必被拦。 -/
theorem sumOf_negative_or_missing_blocks (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (hist : List Event) (c : Call)
    (hm : matchesCall target c = true)
    (hnone : callNumNat c k = none) :
    check ⟨id, .limit target maxCount (.sumOf k) resetBy, msg⟩ hist c = false := by
  simp [check, hm, hnone]

/-- 定理 P5b（`sumOfPer` 缺失金额/负数或缺失分组键 fail-closed 定理）。 -/
theorem sumOfPer_negative_or_missing_blocks (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (ak sk : String) (resetBy : Option Pattern)
    (hist : List Event) (c : Call)
    (hm : matchesCall target c = true)
    (hmiss : callNumNat c ak = none ∨ c.args.lookup sk = none) :
    check ⟨id, .limit target maxCount (.sumOfPer ak sk) resetBy, msg⟩ hist c = false := by
  rcases hmiss with hnone | hsk
  · simp [check, hm, hnone]
  · simp [check, hm, hsk]

/-- 定理 P6（TTL 无绑定新鲜证据存在性）：若 `specSinceLatestTs = some t` 且对 `nowTs` 新鲜，
    则历史中必存在一次执行成功（`ok = true`）的前置事件 `e`，其后无失效事件，且 `e.ts ≤ nowTs ∧ nowTs - e.ts ≤ ttl`。 -/
theorem sinceLatestTs_implies_fresh_ok_witness (need : Pattern) (invOpt : Option Pattern)
    (ttl nowTs t : Nat) (hok : need.requireOk = true) (hist : List Event)
    (h : specSinceLatestTs need invOpt hist = some t)
    (hfresh : isFresh (some ttl) t nowTs = true) :
    ∃ pre e post, hist = pre ++ e :: post ∧
      matchesEvent need e = true ∧ e.ok = true ∧
      e.ts ≤ nowTs ∧ nowTs - e.ts ≤ ttl ∧
      ∀ x ∈ pre, isUnboundInvalid invOpt x = false := by
  have hbounds : t ≤ nowTs ∧ nowTs - t ≤ ttl := by
    unfold isFresh at hfresh
    exact of_decide_eq_true hfresh
  induction hist with
  | nil => simp [specSinceLatestTs] at h
  | cons hd tl ih =>
    unfold specSinceLatestTs at h
    cases hinv : isUnboundInvalid invOpt hd with
    | true => simp [hinv] at h
    | false =>
      simp only [hinv, Bool.false_eq_true, ↓reduceIte] at h
      cases hneed : matchesEvent need hd with
      | true =>
        simp only [hneed, ↓reduceIte, Option.some.injEq] at h
        subst h
        have hdok : hd.ok = true := by
          unfold matchesEvent at hneed
          simp [hok] at hneed
          exact hneed.1.1
        exact ⟨[], hd, tl, rfl, hneed, hdok, hbounds.1, hbounds.2, fun _ hm => by cases hm⟩
      | false =>
        simp only [hneed, Bool.false_eq_true, ↓reduceIte] at h
        obtain ⟨pre, e, post, hsplit, hme, heok, hle, hdiff, hnoinv⟩ := ih h
        refine ⟨hd :: pre, e, post, by simp [hsplit], hme, heok, hle, hdiff, ?_⟩
        intro x hx
        cases hx with
        | head => exact hinv
        | tail _ ht => exact hnoinv x ht

/-- 定理 P7（TTL 超时必拦定理）：若最近一次证据时间戳 `t` 已超过有效期（`nowTs > t + ttl`），
    则 `requireSince` 规则数学上必然拦截该调用。 -/
theorem ttl_expired_blocks (id : String) (msg : Option String)
    (target need : Pattern) (invOpt : Option Pattern) (ttl t : Nat)
    (hist : List Event) (c : Call)
    (hm : matchesCall target c = true)
    (hts : specSinceLatestTs need invOpt hist = some t)
    (hexp : c.ts > t + ttl) :
    check ⟨id, .requireSince target need none invOpt false (some ttl), msg⟩ hist c = false := by
  simp only [check, hm, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hts, isFresh]
  apply decide_eq_false
  omega

/-- 定理 P8（TTL 有绑定新鲜证据存在性）：绑定 TTL 规则放行时，必存在匹配绑定值 `v` 且未失效、未过期的成功前置事件。 -/
theorem sinceBoundLatestTs_implies_fresh_ok_witness (need : Pattern) (b : Binding)
    (invOpt : Option Pattern) (v : Val) (ttl nowTs t : Nat) (hok : need.requireOk = true)
    (hist : List Event) (h : specSinceBoundLatestTs need b invOpt v hist = some t)
    (hfresh : isFresh (some ttl) t nowTs = true) :
    ∃ pre e post, hist = pre ++ e :: post ∧
      matchesEvent need e = true ∧ e.ok = true ∧ e.get b.earlierField = some v ∧
      e.ts ≤ nowTs ∧ nowTs - e.ts ≤ ttl ∧
      ∀ x ∈ pre, isBoundInvalid invOpt b v x = false := by
  have hbounds : t ≤ nowTs ∧ nowTs - t ≤ ttl := by
    unfold isFresh at hfresh
    exact of_decide_eq_true hfresh
  induction hist with
  | nil => simp [specSinceBoundLatestTs] at h
  | cons hd tl ih =>
    unfold specSinceBoundLatestTs at h
    cases hinv : isBoundInvalid invOpt b v hd with
    | true => simp [hinv] at h
    | false =>
      simp only [hinv, Bool.false_eq_true, ↓reduceIte] at h
      cases hw : isBoundWitness need b v hd with
      | true =>
        simp only [hw, ↓reduceIte, Option.some.injEq] at h
        subst h
        unfold isBoundWitness at hw
        simp only [Bool.and_eq_true, beq_iff_eq] at hw
        have hdok : hd.ok = true := by
          have hme := hw.1
          unfold matchesEvent at hme
          simp [hok] at hme
          exact hme.1.1
        exact ⟨[], hd, tl, rfl, hw.1, hdok, hw.2, hbounds.1, hbounds.2, fun _ hm => by cases hm⟩
      | false =>
        simp only [hw, Bool.false_eq_true, ↓reduceIte] at h
        obtain ⟨pre, e, post, hsplit, hme, heok, hget, hle, hdiff, hnoinv⟩ := ih h
        refine ⟨hd :: pre, e, post, by simp [hsplit], hme, heok, hget, hle, hdiff, ?_⟩
        intro x hx
        cases hx with
        | head => exact hinv
        | tail _ ht => exact hnoinv x ht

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
  | optTs (ts : Option Nat)
  | tsBag (tsList : List Nat)
  | valTsMap (entries : List (Val × Nat))
  | valTsBag (entries : List (Val × Nat))
  | valCountMap (entries : List (Val × Nat))
  deriving DecidableEq, Repr

/-- 向分组计数表 `valCountMap` 累加键 `v` 的计数/金额（键不存在则新增 `(v, delta)`）。 -/
def addValCount (v : Val) (delta : Nat) : List (Val × Nat) → List (Val × Nat)
  | [] => [(v, delta)]
  | (w, n) :: rest =>
    if w == v then (w, n + delta) :: rest
    else (w, n) :: addValCount v delta rest

private theorem lookup_addValCount_self (v : Val) (delta : Nat) (xs : List (Val × Nat)) :
    (addValCount v delta xs).lookup v = some ((xs.lookup v).getD 0 + delta) := by
  induction xs with
  | nil => simp [addValCount, List.lookup]
  | cons hd rest ih =>
    rcases hd with ⟨w, n⟩
    unfold addValCount
    by_cases hwv : w = v
    · subst hwv
      simp [List.lookup]
    · have h1 : (w == v) = false := beq_false_of_ne hwv
      have h2 : (v == w) = false := beq_false_of_ne (Ne.symm hwv)
      simp only [h1, Bool.false_eq_true, ↓reduceIte, List.lookup, h2]
      exact ih

private theorem lookup_addValCount_ne (v sv : Val) (delta : Nat)
    (hne : sv ≠ v) (xs : List (Val × Nat)) :
    (addValCount v delta xs).lookup sv = xs.lookup sv := by
  induction xs with
  | nil =>
    have h : (sv == v) = false := beq_false_of_ne hne
    simp [addValCount, List.lookup, h]
  | cons hd rest ih =>
    rcases hd with ⟨w, n⟩
    unfold addValCount
    by_cases hwv : w = v
    · subst hwv
      have h : (sv == w) = false := beq_false_of_ne hne
      simp [List.lookup, h]
    · have h1 : (w == v) = false := beq_false_of_ne hwv
      simp only [h1, Bool.false_eq_true, ↓reduceIte, List.lookup]
      by_cases hsw : sv = w
      · subst hsw; simp
      · have h2 : (sv == w) = false := beq_false_of_ne hsw
        simp only [h2, ih]

def initRuleState (r : Rule) : RuleState :=
  match r.kind with
  | .requireSince _ _ bindOpt _ consumeOnce ttlOpt =>
    match ttlOpt with
    | none =>
      match bindOpt with
      | none => if consumeOnce then .count 0 else .flag false
      | some _ => if consumeOnce then .valBag [] else .valSet []
    | some _ =>
      match bindOpt with
      | none => if consumeOnce then .tsBag [] else .optTs none
      | some _ => if consumeOnce then .valTsBag [] else .valTsMap []
  | .forbidAfter _ _ _ none => .flag false
  | .forbidAfter _ _ _ (some _) => .valSet []
  | .workflow initial _ _ => .wf initial
  | .limit _ _ mode _ =>
    match mode with
    | .total => .count 0
    | .totalPer _ => .valCountMap []
    | .distinctBy _ => .valSet []
    | .consecutiveSame _ => .streak none 0
    | .sumOf _ => .count 0
    | .sumOfPer _ _ => .valCountMap []
  | .deny _ => .stateless
  | .obligate _ _ _ none => .flag false
  | .obligate _ _ _ (some _) => .valSet []

/-- 当新事件 `e` 提交后，增量更新单条规则的 `RuleState`（O(1) / O(|active|)）。 -/
def stepRuleState (r : Rule) (st : RuleState) (e : Event) : RuleState :=
  match r.kind with
  | .requireSince target need bindOpt invOpt consumeOnce ttlOpt =>
    match ttlOpt with
    | none =>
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
                  match b.getTarget e.call with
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
                match b.getTarget e.call with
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
    | some ttl =>
      match bindOpt with
      | none =>
        if consumeOnce then
          let prev := match st with | .tsBag xs => xs | _ => []
          .tsBag (stepTimedTsBag target need invOpt ttl prev e)
        else
          let prev := match st with | .optTs o => o | _ => none
          if isUnboundInvalid invOpt e then .optTs none
          else if matchesEvent need e then .optTs (some e.ts)
          else .optTs prev
      | some b =>
        if consumeOnce then
          let prev := match st with | .valTsBag xs => xs | _ => []
          .valTsBag (stepTimedValTsBag target need b invOpt ttl prev e)
        else
          let prev := match st with | .valTsMap xs => xs | _ => []
          let afterAdd :=
            if matchesEvent need e then
              match e.get b.earlierField with
              | some w => upsertValTs w e.ts prev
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
                  | some w => removeValTs w afterAdd
                  | none => afterAdd
          .valTsMap afterInv
  | .forbidAfter trigger _ clearedBy bindOpt =>
    match bindOpt with
    | none =>
      let prev := match st with | .flag b => b | _ => false
      match clearedBy with
      | some cl =>
        if matchesEvent cl e then .flag false
        else if matchesEvent trigger e then .flag true
        else .flag prev
      | none =>
        if matchesEvent trigger e then .flag true
        else .flag prev
    | some b =>
      let prev := match st with | .valSet xs => xs | _ => []
      let afterAdd :=
        if matchesEvent trigger e then
          match e.get b.earlierField with
          | some w => insertUnique w prev
          | none => prev
        else prev
      let afterClr :=
        match clearedBy with
        | none => afterAdd
        | some cl =>
          if !matchesEvent cl e then afterAdd
          else
            match b.invalidateField with
            | none => []
            | some f =>
              match e.get f with
              | some w => removeAll w afterAdd
              | none => afterAdd
      .valSet afterClr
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
    | .sumOf k =>
      let prev := match st with | .count n => n | _ => 0
      if isUnboundInvalid resetBy e then .count 0
      else .count (prev + (if matchesEvent target e then (callNumNat e.call k).getD 0 else 0))
    | .totalPer sk =>
      let prev := match st with | .valCountMap xs => xs | _ => []
      if isUnboundInvalid resetBy e then .valCountMap []
      else if matchesEvent target e then
        match e.call.args.lookup sk with
        | some w => .valCountMap (addValCount w 1 prev)
        | none => .valCountMap prev
      else .valCountMap prev
    | .sumOfPer ak sk =>
      let prev := match st with | .valCountMap xs => xs | _ => []
      if isUnboundInvalid resetBy e then .valCountMap []
      else if matchesEvent target e then
        match e.call.args.lookup sk with
        | some w => .valCountMap (addValCount w ((callNumNat e.call ak).getD 0) prev)
        | none => .valCountMap prev
      else .valCountMap prev
  | .deny _ => .stateless
  | .obligate trigger fulfill _ bindOpt =>
    match bindOpt with
    | none =>
      let prev := match st with | .flag b => b | _ => false
      if matchesEvent fulfill e then .flag false
      else if matchesEvent trigger e then .flag true
      else .flag prev
    | some b =>
      let prev := match st with | .valSet xs => xs | _ => []
      .valSet (stepObligateBound trigger fulfill b prev e)

/-- O(1) 单规则快速检查器。 -/
def checkRuleFast (r : Rule) (st : RuleState) (c : Call) : Bool :=
  match r.kind with
  | .requireSince target _ bindOpt _ consumeOnce ttlOpt =>
    if !matchesCall target c then true
    else
      match ttlOpt with
      | none =>
        match bindOpt with
        | none =>
          if consumeOnce then
            match st with | .count n => n > 0 | _ => false
          else
            match st with | .flag b => b | _ => false
        | some b =>
          match b.getTarget c with
          | none => false
          | some v =>
            if consumeOnce then
              match st with | .valBag xs => countEq v xs > 0 | _ => false
            else
              match st with | .valSet xs => xs.contains v | _ => false
      | some ttl =>
        match bindOpt with
        | none =>
          if consumeOnce then
            match st with
            | .tsBag xs => xs.any (fun t => isFresh (some ttl) t c.ts)
            | _ => false
          else
            match st with
            | .optTs (some t) => isFresh (some ttl) t c.ts
            | _ => false
        | some b =>
          match b.getTarget c with
          | none => false
          | some v =>
            if consumeOnce then
              match st with
              | .valTsBag xs => xs.any (fun (w, t) => w == v && isFresh (some ttl) t c.ts)
              | _ => false
            else
              match st with
              | .valTsMap xs =>
                match xs.lookup v with
                | some t => isFresh (some ttl) t c.ts
                | none => false
              | _ => false
  | .forbidAfter _ forbidden _ bindOpt =>
    if !matchesCall forbidden c then true
    else
      match bindOpt with
      | none => match st with | .flag b => !b | _ => true
      | some b =>
        match b.getTarget c with
        | none => false
        | some v => match st with | .valSet xs => !xs.contains v | _ => true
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
      | .sumOf k =>
        match callNumNat c k with
        | some amt =>
          match st with | .count spent => spent + amt ≤ maxCount | _ => false
        | none => false
      | .totalPer sk =>
        match c.args.lookup sk with
        | some sv =>
          match st with | .valCountMap xs => (xs.lookup sv).getD 0 < maxCount | _ => false
        | none => false
      | .sumOfPer ak sk =>
        match callNumNat c ak, c.args.lookup sk with
        | some amt, some sv =>
          match st with | .valCountMap xs => (xs.lookup sv).getD 0 + amt ≤ maxCount | _ => false
        | _, _ => false
  | .deny target =>
    !matchesCall target c
  | .obligate _ _ gate bindOpt =>
    if !matchesCall gate c then true
    else
      match bindOpt with
      | none => match st with | .flag b => !b | _ => true
      | some _ => match st with | .valSet xs => xs.isEmpty | _ => true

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

private theorem stepObligateBound_contains_preserved (trigger fulfill : Pattern) (b : Binding)
    (v : Val) (xs : List Val) (e : Event)
    (hmem : xs.contains v = true)
    (hnoFul : isBoundInvalid (some fulfill) b v e = false) :
    (stepObligateBound trigger fulfill b xs e).contains v = true := by
  unfold stepObligateBound
  have hadd : (if matchesEvent trigger e = true then
      match e.get b.earlierField with
      | some w => insertUnique w xs
      | none => xs
    else xs).contains v = true := by
    cases matchesEvent trigger e with
    | false => exact hmem
    | true =>
      simp only [↓reduceIte]
      cases hget : e.get b.earlierField with
      | none => exact hmem
      | some w => simp only [contains_insertUnique, hmem, Bool.or_true]
  cases hmf : matchesEvent fulfill e with
  | false => simp only [Bool.not_false, ↓reduceIte]; exact hadd
  | true =>
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    cases hbf : b.invalidateField with
    | none =>
      simp [isBoundInvalid, hmf, hbf] at hnoFul
    | some f =>
      cases hef : e.get f with
      | none => simp only [hef]; exact hadd
      | some w =>
        have hvw : v ≠ w := by
          intro hEq
          subst hEq
          simp [isBoundInvalid, hmf, hbf, hef] at hnoFul
        simp only [hef, contains_removeAll, bne_iff_ne.mpr hvw, hadd, Bool.and_self]

private theorem contains_true_implies_not_isEmpty {xs : List Val} {v : Val}
    (h : xs.contains v = true) : xs.isEmpty = false := by
  cases xs with
  | nil => simp at h
  | cons _ _ => rfl

/-- 定理 P9（`obligate` 字段绑定资源级终态义务闭环定理，零 `sorry`）：
    若历史上打开/触发了携带实体值 `v`（如 `new_page -> pageId=11`）的义务，
    且自身及后续事件均未对该实体 `v` 履约（如未 `close_page(pageId=11)`），
    则终态门禁调用 `c`（如 `$lifecycle:stop`）数学上必被拦截！ -/
theorem obligate_bound_blocks_unfulfilled (id : String) (msg : Option String)
    (trigger fulfill gate : Pattern) (b : Binding) (v : Val)
    (pre : List Event) (trig : Event) (post : List Event) (c : Call)
    (htrig : matchesEvent trigger trig = true)
    (hval : trig.get b.earlierField = some v)
    (hnotFulTrig : isBoundInvalid (some fulfill) b v trig = false)
    (hnoFul : ∀ x ∈ pre, isBoundInvalid (some fulfill) b v x = false)
    (hgate : matchesCall gate c = true) :
    check ⟨id, .obligate trigger fulfill gate (some b), msg⟩ (pre ++ trig :: post) c = false := by
  have hmem : (specObligateBoundPending trigger fulfill b (pre ++ trig :: post)).contains v = true := by
    induction pre with
    | nil =>
      simp only [List.nil_append, specObligateBoundPending]
      unfold stepObligateBound
      simp only [htrig, ↓reduceIte, hval]
      have hadd : (insertUnique v (specObligateBoundPending trigger fulfill b post)).contains v = true := by
        simp only [contains_insertUnique, beq_self_eq_true, Bool.true_or]
      cases hmf : matchesEvent fulfill trig with
      | false => simp only [Bool.not_false, ↓reduceIte]; exact hadd
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        cases hbf : b.invalidateField with
        | none => simp [isBoundInvalid, hmf, hbf] at hnotFulTrig
        | some f =>
          cases hef : trig.get f with
          | none => simp only [hef]; exact hadd
          | some w =>
            have hvw : v ≠ w := by
              intro hEq
              subst hEq
              simp [isBoundInvalid, hmf, hbf, hef] at hnotFulTrig
            simp only [hef, contains_removeAll, bne_iff_ne.mpr hvw, hadd, Bool.and_self]
    | cons hd tl ih =>
      simp only [List.cons_append, specObligateBoundPending]
      exact stepObligateBound_contains_preserved trigger fulfill b v _ hd
        (ih (fun x hx => hnoFul x (List.mem_cons_of_mem _ hx)))
        (hnoFul hd List.mem_cons_self)
  simp [check, hgate, contains_true_implies_not_isEmpty hmem]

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

private theorem lookup_removeValTs_self (v : Val) (xs : List (Val × Nat)) :
    (removeValTs v xs).lookup v = none := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨w, t⟩
    simp only [removeValTs, List.filter_cons]
    by_cases hwv : w = v
    · subst hwv
      simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      exact ih
    · have hb : (w != v) = true := bne_iff_ne.mpr hwv
      have hne : (v == w) = false := beq_false_of_ne (Ne.symm hwv)
      simp only [hb, ↓reduceIte, List.lookup_cons, hne]
      exact ih

private theorem lookup_removeValTs_ne (v w : Val) (hne : v ≠ w) (xs : List (Val × Nat)) :
    (removeValTs w xs).lookup v = xs.lookup v := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨k, t⟩
    simp only [removeValTs, List.filter_cons]
    by_cases hkw : k = w
    · subst hkw
      have hne2 : (v == k) = false := beq_false_of_ne hne
      simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, List.lookup_cons, hne2]
      exact ih
    · have hb : (k != w) = true := bne_iff_ne.mpr hkw
      simp only [hb, ↓reduceIte, List.lookup_cons]
      cases (v == k)
      · exact ih
      · rfl

private theorem lookup_upsertValTs (v w : Val) (t : Nat) (xs : List (Val × Nat)) :
    (upsertValTs w t xs).lookup v = if w == v then some t else xs.lookup v := by
  unfold upsertValTs
  simp only [List.lookup_cons]
  by_cases hwv : w = v
  · subst hwv; simp
  · have h1 : (v == w) = false := beq_false_of_ne (Ne.symm hwv)
    have h2 : (w == v) = false := beq_false_of_ne hwv
    simp only [h1, h2, Bool.false_eq_true, ↓reduceIte]
    exact lookup_removeValTs_ne v w (Ne.symm hwv) xs

/-- 核心等价引理：单条规则的增量状态重放精确对应其参考规范函数。 -/
theorem replay_checkRuleFast_eq_check (r : Rule) (hist : List Event) (c : Call) :
    checkRuleFast r (replayRuleState r hist) c = check r hist c := by
  rcases r with ⟨id, kind, msg⟩
  cases kind with
  | deny target =>
    simp [checkRuleFast, check]
  | obligate trigger fulfill gate bindOpt =>
    cases bindOpt with
    | none =>
      have hst : replayRuleState ⟨id, .obligate trigger fulfill gate none, msg⟩ hist =
          .flag (specObligatePending trigger fulfill hist) := by
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specObligatePending]
          split
          · rfl
          · split <;> rfl
      rw [hst]
      simp [checkRuleFast, check]
    | some b =>
      have hst : replayRuleState ⟨id, .obligate trigger fulfill gate (some b), msg⟩ hist =
          .valSet (specObligateBoundPending trigger fulfill b hist) := by
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specObligateBoundPending]
      rw [hst]
      simp [checkRuleFast, check]
  | forbidAfter trigger forbidden clearedBy bindOpt =>
    cases bindOpt with
    | none =>
      have hst : replayRuleState ⟨id, .forbidAfter trigger forbidden clearedBy none, msg⟩ hist =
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
    | some b =>
      have hst : ∃ xs, replayRuleState ⟨id, .forbidAfter trigger forbidden clearedBy (some b), msg⟩ hist = .valSet xs ∧
          ∀ v, xs.contains v = specForbidBoundActive trigger b clearedBy v hist := by
        cases clearedBy with
        | none =>
          induction hist with
          | nil => exact ⟨[], rfl, fun _ => rfl⟩
          | cons e older ih =>
            obtain ⟨xs, hxs, heq⟩ := ih
            simp only [replayRuleState, hxs, stepRuleState]
            refine ⟨_, rfl, fun v => ?_⟩
            simp only [specForbidBoundActive, isBoundInvalid, Bool.false_eq_true, ↓reduceIte]
            unfold isBoundWitness
            cases hmt : matchesEvent trigger e with
            | false =>
              simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
              exact heq v
            | true =>
              simp only [Bool.true_and, ↓reduceIte]
              cases hget : e.get b.earlierField with
              | none =>
                have h0 : (Option.none == some v) = false := rfl
                simp only [h0, Bool.false_eq_true, ↓reduceIte]
                exact heq v
              | some w =>
                simp only [contains_insertUnique, heq v]
                by_cases hwv : w = v
                · subst hwv; simp
                · have hne1 : (w == v) = false := beq_false_of_ne hwv
                  have hne2 : (some w == some v) = false := beq_false_of_ne (fun h => hwv (Option.some.inj h))
                  simp [hne1, hne2]
        | some cl =>
          induction hist with
          | nil => exact ⟨[], rfl, fun _ => rfl⟩
          | cons e older ih =>
            obtain ⟨xs, hxs, heq⟩ := ih
            simp only [replayRuleState, hxs, stepRuleState]
            refine ⟨_, rfl, fun v => ?_⟩
            simp only [specForbidBoundActive]
            cases hmc : matchesEvent cl e with
            | false =>
              have hinvF : isBoundInvalid (some cl) b v e = false := by
                simp [isBoundInvalid, hmc]
              simp only [hinvF, Bool.false_eq_true, Bool.not_false, ↓reduceIte]
              unfold isBoundWitness
              cases hmt : matchesEvent trigger e with
              | false =>
                simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                exact heq v
              | true =>
                simp only [Bool.true_and, ↓reduceIte]
                cases hget : e.get b.earlierField with
                | none =>
                  have h0 : (Option.none == some v) = false := rfl
                  simp only [h0, Bool.false_eq_true, ↓reduceIte]
                  exact heq v
                | some w =>
                  simp only [contains_insertUnique, heq v]
                  by_cases hwv : w = v
                  · subst hwv; simp
                  · have hne1 : (w == v) = false := beq_false_of_ne hwv
                    have hne2 : (some w == some v) = false := beq_false_of_ne (fun h => hwv (Option.some.inj h))
                    simp [hne1, hne2]
            | true =>
              simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
              cases hbf : b.invalidateField with
              | none =>
                have hinvT : isBoundInvalid (some cl) b v e = true := by
                  simp [isBoundInvalid, hmc, hbf]
                simp [hinvT]
              | some f =>
                cases hef : e.get f with
                | none =>
                  have hinvF : isBoundInvalid (some cl) b v e = false := by
                    simp [isBoundInvalid, hmc, hbf, hef]
                  simp only [hef, hinvF, Bool.false_eq_true, ↓reduceIte]
                  unfold isBoundWitness
                  cases hmt : matchesEvent trigger e with
                  | false =>
                    simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                    exact heq v
                  | true =>
                    simp only [Bool.true_and, ↓reduceIte]
                    cases hget : e.get b.earlierField with
                    | none =>
                      have h0 : (Option.none == some v) = false := rfl
                      simp only [h0, Bool.false_eq_true, ↓reduceIte]
                      exact heq v
                    | some w =>
                      simp only [contains_insertUnique, heq v]
                      by_cases hwv : w = v
                      · subst hwv; simp
                      · have hne1 : (w == v) = false := beq_false_of_ne hwv
                        have hne2 : (some w == some v) = false := beq_false_of_ne (fun h => hwv (Option.some.inj h))
                        simp [hne1, hne2]
                | some w =>
                  simp only [hef, contains_removeAll]
                  by_cases hvw : v = w
                  · subst hvw
                    have hinvT : isBoundInvalid (some cl) b v e = true := by
                      simp [isBoundInvalid, hmc, hbf, hef]
                    simp [hinvT]
                  · have hinvF : isBoundInvalid (some cl) b v e = false := by
                      have hne : (some w == some v) = false := beq_false_of_ne (fun h => hvw (Option.some.inj h).symm)
                      simp [isBoundInvalid, hmc, hbf, hef, hne]
                    have hneB : (v != w) = true := bne_iff_ne.mpr hvw
                    simp only [hinvF, hneB, Bool.false_eq_true, Bool.true_and, ↓reduceIte]
                    unfold isBoundWitness
                    cases hmt : matchesEvent trigger e with
                    | false =>
                      simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                      exact heq v
                    | true =>
                      simp only [Bool.true_and, ↓reduceIte]
                      cases hget : e.get b.earlierField with
                      | none =>
                        have h0 : (Option.none == some v) = false := rfl
                        simp only [h0, Bool.false_eq_true, ↓reduceIte]
                        exact heq v
                      | some u =>
                        simp only [contains_insertUnique, heq v]
                        by_cases huv : u = v
                        · subst huv; simp
                        · have hne1 : (u == v) = false := beq_false_of_ne huv
                          have hne2 : (some u == some v) = false := beq_false_of_ne (fun h => huv (Option.some.inj h))
                          simp [hne1, hne2]
      obtain ⟨xs, hst, heq⟩ := hst
      rw [hst]
      simp only [checkRuleFast, check]
      cases matchesCall forbidden c with
      | false => rfl
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        cases b.getTarget c with
        | none => rfl
        | some v => dsimp only; rw [heq v]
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
    | sumOf k =>
      have hst : replayRuleState ⟨id, .limit target maxCount (.sumOf k) resetBy, msg⟩ hist =
          .count (specLimitSum target k resetBy hist) := by
        induction hist with
        | nil => rfl
        | cons e older ih =>
          simp only [replayRuleState, ih, stepRuleState, specLimitSum]
          split <;> rfl
      rw [hst]
      simp [checkRuleFast, check]
    | totalPer sk =>
      have hst : ∃ xs, replayRuleState ⟨id, .limit target maxCount (.totalPer sk) resetBy, msg⟩ hist =
          .valCountMap xs ∧
          ∀ sv, (xs.lookup sv).getD 0 = specLimitTotalPer target sk resetBy sv hist := by
        induction hist with
        | nil => exact ⟨[], rfl, fun _ => rfl⟩
        | cons e older ih =>
          obtain ⟨xs, hxs, hlu⟩ := ih
          simp only [replayRuleState, hxs, stepRuleState]
          cases hinv : isUnboundInvalid resetBy e with
          | true => exact ⟨[], by simp, fun sv => by simp [specLimitTotalPer, hinv]⟩
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            cases hm : matchesEvent target e with
            | false =>
              exact ⟨xs, rfl, fun sv => by simp [specLimitTotalPer, hinv, hm, hlu sv]⟩
            | true =>
              cases hk : e.call.args.lookup sk with
              | none =>
                exact ⟨xs, rfl, fun sv => by simp [specLimitTotalPer, hinv, hm, hk, hlu sv]⟩
              | some w =>
                refine ⟨addValCount w 1 xs, rfl, fun sv => ?_⟩
                by_cases hsw : sv = w
                · subst hsw
                  rw [lookup_addValCount_self]
                  simp [specLimitTotalPer, hinv, hm, hk, hlu sv]
                · rw [lookup_addValCount_ne w sv 1 hsw]
                  have hne : (some w == some sv) = false := beq_false_of_ne (fun h => hsw (Option.some.inj h).symm)
                  simp [specLimitTotalPer, hinv, hm, hk, hne, hlu sv]
      obtain ⟨xs, hxs, hlu⟩ := hst
      rw [hxs]
      simp only [checkRuleFast, check]
      cases matchesCall target c with
      | false => rfl
      | true =>
        cases c.args.lookup sk with
        | none => rfl
        | some sv => simp [hlu sv]
    | sumOfPer ak sk =>
      have hst : ∃ xs, replayRuleState ⟨id, .limit target maxCount (.sumOfPer ak sk) resetBy, msg⟩ hist =
          .valCountMap xs ∧
          ∀ sv, (xs.lookup sv).getD 0 = specLimitSumPer target ak sk resetBy sv hist := by
        induction hist with
        | nil => exact ⟨[], rfl, fun _ => rfl⟩
        | cons e older ih =>
          obtain ⟨xs, hxs, hlu⟩ := ih
          simp only [replayRuleState, hxs, stepRuleState]
          cases hinv : isUnboundInvalid resetBy e with
          | true => exact ⟨[], by simp, fun sv => by simp [specLimitSumPer, hinv]⟩
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            cases hm : matchesEvent target e with
            | false =>
              exact ⟨xs, rfl, fun sv => by simp [specLimitSumPer, hinv, hm, hlu sv]⟩
            | true =>
              cases hk : e.call.args.lookup sk with
              | none =>
                exact ⟨xs, rfl, fun sv => by simp [specLimitSumPer, hinv, hm, hk, hlu sv]⟩
              | some w =>
                refine ⟨addValCount w ((callNumNat e.call ak).getD 0) xs, rfl, fun sv => ?_⟩
                by_cases hsw : sv = w
                · subst hsw
                  rw [lookup_addValCount_self]
                  simp [specLimitSumPer, hinv, hm, hk, hlu sv]
                · rw [lookup_addValCount_ne w sv ((callNumNat e.call ak).getD 0) hsw]
                  have hne : (some w == some sv) = false := beq_false_of_ne (fun h => hsw (Option.some.inj h).symm)
                  simp [specLimitSumPer, hinv, hm, hk, hne, hlu sv]
      obtain ⟨xs, hxs, hlu⟩ := hst
      rw [hxs]
      simp only [checkRuleFast, check]
      cases matchesCall target c with
      | false => rfl
      | true =>
        cases callNumNat c ak with
        | none => rfl
        | some amt =>
          cases c.args.lookup sk with
          | none => rfl
          | some sv => simp [hlu sv]
  | requireSince target need bindOpt invOpt consumeOnce ttlOpt =>
    cases ttlOpt with
    | none =>
      cases bindOpt with
      | none =>
        cases consumeOnce with
        | false =>
          have hst : replayRuleState ⟨id, .requireSince target need none invOpt false none, msg⟩ hist =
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
          have hst : replayRuleState ⟨id, .requireSince target need none invOpt true none, msg⟩ hist =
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
          have hst : ∃ xs, replayRuleState ⟨id, .requireSince target need (some b) invOpt false none, msg⟩ hist = .valSet xs ∧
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
          · cases b.getTarget c with
            | none => rfl
            | some v => exact heq v
        | true =>
          have hst : ∃ xs, replayRuleState ⟨id, .requireSince target need (some b) invOpt true none, msg⟩ hist = .valBag xs ∧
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
                      match b.getTarget e.call with
                      | some w => removeOne w base
                      | none => base
                    else base) = if isBoundConsume target b v e = true then countEq v base - 1 else countEq v base := by
                  intro base
                  unfold isBoundConsume
                  cases hmt : matchesEvent target e with
                  | false => simp
                  | true =>
                    simp only [↓reduceIte, Bool.true_and]
                    cases hl : b.getTarget e.call with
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
                        match b.getTarget e.call with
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
                      cases hl : b.getTarget e.call with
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
          · cases b.getTarget c with
            | none => rfl
            | some v => simp [heq v]
    | some ttl =>
      cases bindOpt with
      | none =>
        cases consumeOnce with
        | false =>
          have hst : replayRuleState ⟨id, .requireSince target need none invOpt false (some ttl), msg⟩ hist =
              .optTs (specSinceLatestTs need invOpt hist) := by
            induction hist with
            | nil => rfl
            | cons e older ih =>
              simp only [replayRuleState, ih, stepRuleState, specSinceLatestTs, Bool.false_eq_true, ↓reduceIte]
              split
              · rfl
              · split <;> rfl
          rw [hst]
          simp only [checkRuleFast, check, Bool.false_eq_true, ↓reduceIte]
          split
          · rfl
          · cases specSinceLatestTs need invOpt hist <;> rfl
        | true =>
          have hst : replayRuleState ⟨id, .requireSince target need none invOpt true (some ttl), msg⟩ hist =
              .tsBag (specSinceTimedBag target need invOpt ttl hist) := by
            induction hist with
            | nil => rfl
            | cons e older ih =>
              simp only [replayRuleState, ih, stepRuleState, specSinceTimedBag, ↓reduceIte]
          rw [hst]; simp [checkRuleFast, check]
      | some b =>
        cases consumeOnce with
        | false =>
          have hst : ∃ xs, replayRuleState ⟨id, .requireSince target need (some b) invOpt false (some ttl), msg⟩ hist = .valTsMap xs ∧
              ∀ v, xs.lookup v = specSinceBoundLatestTs need b invOpt v hist := by
            cases invOpt with
            | none =>
              induction hist with
              | nil => exact ⟨[], rfl, fun _ => rfl⟩
              | cons e older ih =>
                obtain ⟨xs, hxs, heq⟩ := ih
                simp only [replayRuleState, hxs, stepRuleState, Bool.false_eq_true, ↓reduceIte]
                refine ⟨_, rfl, fun v => ?_⟩
                simp only [specSinceBoundLatestTs, isBoundInvalid, Bool.false_eq_true, ↓reduceIte]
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
                    rw [lookup_upsertValTs, heq v]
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
                unfold specSinceBoundLatestTs isBoundInvalid
                have hadd :
                    (if matchesEvent need e = true then
                      match e.get b.earlierField with
                      | some w => upsertValTs w e.ts xs
                      | none => xs
                    else xs).lookup v =
                    if isBoundWitness need b v e = true then some e.ts else xs.lookup v := by
                  unfold isBoundWitness
                  cases hmn : matchesEvent need e with
                  | false => simp
                  | true =>
                    simp only [↓reduceIte, Bool.true_and]
                    cases hg : e.get b.earlierField with
                    | none => simp
                    | some w =>
                      rw [lookup_upsertValTs]
                      by_cases hwv : w = v
                      · subst hwv; simp
                      · simp [beq_false_of_ne hwv]
                cases hmi : matchesEvent inv e with
                | false =>
                  simp only [hmi, Bool.not_false, ↓reduceIte, Bool.false_eq_true]
                  rw [hadd, heq v]
                | true =>
                  simp only [hmi, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                  cases hf : b.invalidateField with
                  | none => simp
                  | some f =>
                    dsimp only
                    split
                    · next w hgf =>
                      simp only [hgf]
                      by_cases hvw : v = w
                      · subst hvw
                        simp [lookup_removeValTs_self]
                      · simp only [lookup_removeValTs_ne v w hvw, Option.some.injEq, beq_iff_eq, Ne.symm hvw, ↓reduceIte]
                        rw [hadd, heq v]
                    · next hgf =>
                      simp only [hgf, beq_iff_eq, reduceCtorEq, ↓reduceIte]
                      rw [hadd, heq v]
          obtain ⟨xs, hxs, heq⟩ := hst
          rw [hxs]
          simp only [checkRuleFast, check, Bool.false_eq_true, ↓reduceIte]
          split
          · rfl
          · cases b.getTarget c with
            | none => rfl
            | some v => simp [heq v]
        | true =>
          have hst : replayRuleState ⟨id, .requireSince target need (some b) invOpt true (some ttl), msg⟩ hist =
              .valTsBag (specSinceBoundTimedBag target need b invOpt ttl hist) := by
            induction hist with
            | nil => rfl
            | cons e older ih =>
              simp only [replayRuleState, ih, stepRuleState, specSinceBoundTimedBag, ↓reduceIte]
          rw [hst]
          simp [checkRuleFast, check]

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
  | .requireSince target _ none _ true none =>
    let cur := match st with | .count n => n | _ => 0
    if matchesCall target p then .count (cur - 1) else .count cur
  | .requireSince target _ none _ true (some ttl) =>
    let cur := match st with | .tsBag xs => xs | _ => []
    if matchesCall target p then .tsBag (removeOneFreshTs ttl p.ts cur) else .tsBag cur
  | .requireSince target _ (some b) _ true none =>
    let cur := match st with | .valBag xs => xs | _ => []
    if matchesCall target p then
      match b.getTarget p with
      | some w => .valBag (removeOne w cur)
      | none => .valBag cur
    else .valBag cur
  | .requireSince target _ (some b) _ true (some ttl) =>
    let cur := match st with | .valTsBag xs => xs | _ => []
    if matchesCall target p then
      match b.getTarget p with
      | some w => .valTsBag (removeOneFreshValTs ttl p.ts w cur)
      | none => .valTsBag cur
    else .valTsBag cur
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
  | .limit target _ (.sumOf k) _ =>
    let cur := match st with | .count n => n | _ => 0
    if matchesCall target p then
      .count (cur + (callNumNat p k).getD 0)
    else .count cur
  | .limit target _ (.totalPer sk) _ =>
    let cur := match st with | .valCountMap xs => xs | _ => []
    if matchesCall target p then
      match p.args.lookup sk with
      | some w => .valCountMap (addValCount w 1 cur)
      | none => .valCountMap cur
    else .valCountMap cur
  | .limit target _ (.sumOfPer ak sk) _ =>
    let cur := match st with | .valCountMap xs => xs | _ => []
    if matchesCall target p then
      match p.args.lookup sk with
      | some w => .valCountMap (addValCount w ((callNumNat p ak).getD 0) cur)
      | none => .valCountMap cur
    else .valCountMap cur
  | _ => st

def applyPending (r : Rule) (st : RuleState) (pending : List Call) : RuleState :=
  pending.foldl (reserveRuleState r) st

def checkRuleWithPending (r : Rule) (st : RuleState) (pending : List Call) (c : Call) : Bool :=
  checkRuleFast r (applyPending r st pending) c

def checkFastWithPending (rules : List Rule) (sts : FastState) (pending : List Call) (c : Call) : Bool :=
  if !pending.isEmpty && c.tool == "$lifecycle:stop" then false
  else (rules.zip sts).all fun (r, st) => checkRuleWithPending r st pending c

theorem pending_blocks_stop (rules : List Rule) (sts : FastState) (p : Call)
    (ps : List Call) (c : Call) (hc : c.tool = "$lifecycle:stop") :
    checkFastWithPending rules sts (p :: ps) c = false := by
  simp [checkFastWithPending, hc]

/-- 定理 R1（无并发时与 `checkFast` 恒等）：`pending = []` 时并发预占退化为普通 `checkFast`。 -/
theorem checkFastWithPending_nil (rules : List Rule) (sts : FastState) (c : Call) :
    checkFastWithPending rules sts [] c = checkFast rules sts c := rfl

private def countMatchingCalls (pat : Pattern) (cs : List Call) : Nat :=
  (cs.filter (matchesCall pat)).length

private theorem applyPending_consumeCount (id : String) (msg : Option String)
    (target need : Pattern) (invOpt : Option Pattern) (n : Nat) (pending : List Call) :
    applyPending ⟨id, .requireSince target need none invOpt true none, msg⟩ (.count n) pending =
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
    checkRuleWithPending ⟨id, .requireSince target need none invOpt true none, msg⟩ (.count n) pending c = false := by
  unfold checkRuleWithPending
  rw [applyPending_consumeCount]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have hz : n - countMatchingCalls target pending = 0 := Nat.sub_eq_zero_of_le hexh
  simp [hz]

private def sumMatchingCalls (pat : Pattern) (k : String) : List Call → Nat
  | [] => 0
  | p :: rest => (if matchesCall pat p then (callNumNat p k).getD 0 else 0) + sumMatchingCalls pat k rest

private theorem applyPending_limitSum (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (spent : Nat) (pending : List Call) :
    applyPending ⟨id, .limit target maxCount (.sumOf k) resetBy, msg⟩ (.count spent) pending =
      .count (spent + sumMatchingCalls target k pending) := by
  induction pending generalizing spent with
  | nil => simp [applyPending, sumMatchingCalls]
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState, sumMatchingCalls]
    cases hm : matchesCall target p with
    | true =>
      simp only [↓reduceIte]
      have hrec := ih (spent + (callNumNat p k).getD 0)
      unfold applyPending at hrec
      rw [hrec]
      congr 1
      omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
      have hrec := ih spent
      unfold applyPending at hrec
      exact hrec

/-- 定理 R4（数值聚合预算 `sumOf` 并发防超支，零 `sorry`）：
    若已累计花费 `spent` 且并发队列中待完成调用合计占用 `pendingSum`，
    只要 `spent + pendingSum + amt > maxCount`，新的匹配调用 `c` 数学上必然被拦截！ -/
theorem reserve_sumOf_blocks_when_over_budget (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (spent amt : Nat) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hamt : callNumNat c k = some amt)
    (hover : spent + sumMatchingCalls target k pending + amt > maxCount) :
    checkRuleWithPending ⟨id, .limit target maxCount (.sumOf k) resetBy, msg⟩ (.count spent) pending c = false := by
  unfold checkRuleWithPending
  rw [applyPending_limitSum]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hamt]
  exact decide_eq_false (Nat.not_le.mpr hover)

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

private def countBoundMatchingCalls (pat : Pattern) (b : Binding) (v : Val) : List Call → Nat
  | [] => 0
  | p :: rest =>
    (if matchesCall pat p && b.getTarget p == some v then 1 else 0) +
    countBoundMatchingCalls pat b v rest

private theorem applyPending_boundConsume (id : String) (msg : Option String)
    (target need : Pattern) (b : Binding) (invOpt : Option Pattern)
    (v : Val) (xs : List Val) (pending : List Call) :
    ∃ ys, applyPending ⟨id, .requireSince target need (some b) invOpt true none, msg⟩ (.valBag xs) pending = .valBag ys ∧
      countEq v ys = countEq v xs - countBoundMatchingCalls target b v pending := by
  induction pending generalizing xs with
  | nil => exact ⟨xs, rfl, by simp [countBoundMatchingCalls]⟩
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState, countBoundMatchingCalls]
    cases hm : matchesCall target p with
    | false =>
      simp only [Bool.false_eq_true, Bool.false_and, ↓reduceIte, Nat.zero_add]
      exact ih xs
    | true =>
      simp only [Bool.true_and, ↓reduceIte]
      cases hlu : b.getTarget p with
      | none =>
        have h0 : (Option.none == some v) = false := rfl
        simp only [h0, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
        exact ih xs
      | some w =>
        obtain ⟨ys, hys, hcnt⟩ := ih (removeOne w xs)
        refine ⟨ys, hys, ?_⟩
        by_cases hvw : v = w
        · subst hvw
          rw [hcnt, countEq_removeOne_self]
          simp only [beq_self_eq_true, ↓reduceIte]
          omega
        · have hne : (some w == some v) = false := beq_false_of_ne (fun h => hvw (Option.some.inj h).symm)
          rw [hcnt, countEq_removeOne_ne v w hvw]
          simp only [hne, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]

/-- 定理 R5（带字段/复合绑定的单次消费并发防双花，零 `sorry`）：
    若实体 `v`（如 `draftId="dr-1"` 或复合键 `(tenantId, docId)`）当前剩余 `countEq v xs` 份单次凭证，
    且并发队列中已有至少 `countEq v xs` 个针对同一实体 `v` 的在途调用，
    则新的针对 `v` 的匹配调用 `c` 数学上必然被拦截（彻底杜绝并行双发同一草稿）。 -/
theorem reserve_consumeOnce_bound_blocks_when_exhausted (id : String) (msg : Option String)
    (target need : Pattern) (b : Binding) (invOpt : Option Pattern)
    (v : Val) (xs : List Val) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hcarg : b.getTarget c = some v)
    (hexh : countEq v xs ≤ countBoundMatchingCalls target b v pending) :
    checkRuleWithPending ⟨id, .requireSince target need (some b) invOpt true none, msg⟩ (.valBag xs) pending c = false := by
  obtain ⟨ys, hys, hcnt⟩ := applyPending_boundConsume id msg target need b invOpt v xs pending
  unfold checkRuleWithPending
  rw [hys]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hcarg]
  have hz : countEq v ys = 0 := by omega
  simp [hz]

private def countScopedMatchingCalls (pat : Pattern) (sk : String) (sv : Val) : List Call → Nat
  | [] => 0
  | p :: rest =>
    (if matchesCall pat p && p.args.lookup sk == some sv then 1 else 0) +
    countScopedMatchingCalls pat sk sv rest

private theorem applyPending_totalPer (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (sk : String) (resetBy : Option Pattern)
    (sv : Val) (xs : List (Val × Nat)) (pending : List Call) :
    ∃ ys, applyPending ⟨id, .limit target maxCount (.totalPer sk) resetBy, msg⟩ (.valCountMap xs) pending = .valCountMap ys ∧
      (ys.lookup sv).getD 0 = (xs.lookup sv).getD 0 + countScopedMatchingCalls target sk sv pending := by
  induction pending generalizing xs with
  | nil => exact ⟨xs, rfl, by simp [countScopedMatchingCalls]⟩
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState, countScopedMatchingCalls]
    cases hm : matchesCall target p with
    | false =>
      simp only [Bool.false_eq_true, Bool.false_and, ↓reduceIte, Nat.zero_add]
      exact ih xs
    | true =>
      simp only [Bool.true_and, ↓reduceIte]
      cases hk : p.args.lookup sk with
      | none =>
        have h0 : (Option.none == some sv) = false := rfl
        simp only [h0, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
        exact ih xs
      | some w =>
        obtain ⟨ys, hys, hlu⟩ := ih (addValCount w 1 xs)
        refine ⟨ys, hys, ?_⟩
        by_cases hsw : sv = w
        · subst hsw
          rw [hlu, lookup_addValCount_self]
          simp only [Option.getD_some, beq_self_eq_true, ↓reduceIte]
          omega
        · rw [hlu, lookup_addValCount_ne w sv 1 hsw]
          have hne : (some w == some sv) = false := beq_false_of_ne (fun h => hsw (Option.some.inj h).symm)
          simp only [hne, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]

/-- 定理 R10（分组次数上限 `totalPer` 并发防超发，零 `sorry`）。 -/
theorem reserve_totalPer_blocks_when_saturated (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (sk : String) (resetBy : Option Pattern)
    (sv : Val) (xs : List (Val × Nat)) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hcscope : c.args.lookup sk = some sv)
    (hsat : (xs.lookup sv).getD 0 + countScopedMatchingCalls target sk sv pending ≥ maxCount) :
    checkRuleWithPending ⟨id, .limit target maxCount (.totalPer sk) resetBy, msg⟩ (.valCountMap xs) pending c = false := by
  obtain ⟨ys, hys, hlu⟩ := applyPending_totalPer id msg target maxCount sk resetBy sv xs pending
  unfold checkRuleWithPending
  rw [hys]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hcscope]
  exact decide_eq_false (Nat.not_lt.mpr (by omega))

private def sumScopedMatchingCalls (pat : Pattern) (ak sk : String) (sv : Val) : List Call → Nat
  | [] => 0
  | p :: rest =>
    (if matchesCall pat p && p.args.lookup sk == some sv then (callNumNat p ak).getD 0 else 0) +
    sumScopedMatchingCalls pat ak sk sv rest

private theorem applyPending_sumOfPer (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (ak sk : String) (resetBy : Option Pattern)
    (sv : Val) (xs : List (Val × Nat)) (pending : List Call) :
    ∃ ys, applyPending ⟨id, .limit target maxCount (.sumOfPer ak sk) resetBy, msg⟩ (.valCountMap xs) pending = .valCountMap ys ∧
      (ys.lookup sv).getD 0 = (xs.lookup sv).getD 0 + sumScopedMatchingCalls target ak sk sv pending := by
  induction pending generalizing xs with
  | nil => exact ⟨xs, rfl, by simp [sumScopedMatchingCalls]⟩
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState, sumScopedMatchingCalls]
    cases hm : matchesCall target p with
    | false =>
      simp only [Bool.false_eq_true, Bool.false_and, ↓reduceIte, Nat.zero_add]
      exact ih xs
    | true =>
      simp only [Bool.true_and, ↓reduceIte]
      cases hk : p.args.lookup sk with
      | none =>
        have h0 : (Option.none == some sv) = false := rfl
        simp only [h0, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
        exact ih xs
      | some w =>
        obtain ⟨ys, hys, hlu⟩ := ih (addValCount w ((callNumNat p ak).getD 0) xs)
        refine ⟨ys, hys, ?_⟩
        by_cases hsw : sv = w
        · subst hsw
          rw [hlu, lookup_addValCount_self]
          simp only [Option.getD_some, beq_self_eq_true, ↓reduceIte]
          omega
        · rw [hlu, lookup_addValCount_ne w sv ((callNumNat p ak).getD 0) hsw]
          have hne : (some w == some sv) = false := beq_false_of_ne (fun h => hsw (Option.some.inj h).symm)
          simp only [hne, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]

/-- 定理 R11（分组数值预算 `sumOfPer` 并发防超支，零 `sorry`）。 -/
theorem reserve_sumOfPer_blocks_when_over_budget (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (ak sk : String) (resetBy : Option Pattern)
    (sv : Val) (amt : Nat) (xs : List (Val × Nat)) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hamt : callNumNat c ak = some amt)
    (hcscope : c.args.lookup sk = some sv)
    (hover : (xs.lookup sv).getD 0 + sumScopedMatchingCalls target ak sk sv pending + amt > maxCount) :
    checkRuleWithPending ⟨id, .limit target maxCount (.sumOfPer ak sk) resetBy, msg⟩ (.valCountMap xs) pending c = false := by
  obtain ⟨ys, hys, hlu⟩ := applyPending_sumOfPer id msg target maxCount ak sk resetBy sv xs pending
  unfold checkRuleWithPending
  rw [hys]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hamt, hcscope]
  exact decide_eq_false (Nat.not_le.mpr (by omega))

private def countFreshTs (ttl nowTs : Nat) : List Nat → Nat
  | [] => 0
  | t :: rest => (if isFresh (some ttl) t nowTs then 1 else 0) + countFreshTs ttl nowTs rest

private theorem countFreshTs_eq_zero_iff_any_false (ttl nowTs : Nat) (xs : List Nat) :
    countFreshTs ttl nowTs xs = 0 ↔ xs.any (fun t => isFresh (some ttl) t nowTs) = false := by
  induction xs with
  | nil => simp [countFreshTs]
  | cons t rest ih =>
    simp only [countFreshTs, List.any_cons, Bool.or_eq_false_iff]
    cases hf : isFresh (some ttl) t nowTs <;> simp [ih]

private theorem countFreshTs_removeOneFreshTs (ttl nowTs : Nat) (xs : List Nat) :
    countFreshTs ttl nowTs (removeOneFreshTs ttl nowTs xs) = countFreshTs ttl nowTs xs - 1 := by
  induction xs with
  | nil => rfl
  | cons t rest ih =>
    unfold removeOneFreshTs
    cases hf : isFresh (some ttl) t nowTs with
    | true =>
      simp only [↓reduceIte, countFreshTs, hf]
      omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, countFreshTs, hf, Nat.zero_add]
      exact ih

private theorem applyPending_ttlConsume (id : String) (msg : Option String)
    (target need : Pattern) (invOpt : Option Pattern) (ttl nowTs : Nat)
    (xs : List Nat) (pending : List Call)
    (hsameTs : ∀ p ∈ pending, p.ts = nowTs) :
    ∃ ys, applyPending ⟨id, .requireSince target need none invOpt true (some ttl), msg⟩ (.tsBag xs) pending = .tsBag ys ∧
      countFreshTs ttl nowTs ys = countFreshTs ttl nowTs xs - countMatchingCalls target pending := by
  induction pending generalizing xs with
  | nil => exact ⟨xs, rfl, by simp [countMatchingCalls]⟩
  | cons p rest ih =>
    have hpTs : p.ts = nowTs := hsameTs p List.mem_cons_self
    have hrestTs : ∀ q ∈ rest, q.ts = nowTs := fun q hq => hsameTs q (List.mem_cons_of_mem _ hq)
    simp only [applyPending, List.foldl_cons, reserveRuleState, countMatchingCalls, List.filter_cons]
    cases hm : matchesCall target p with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact ih xs hrestTs
    | true =>
      simp only [↓reduceIte, hpTs, List.length_cons]
      obtain ⟨ys, hys, hcnt⟩ := ih (removeOneFreshTs ttl nowTs xs) hrestTs
      refine ⟨ys, hys, ?_⟩
      unfold countMatchingCalls at hcnt
      rw [hcnt, countFreshTs_removeOneFreshTs]
      omega

/-- 定理 R6（带 TTL 时效的单次消费并发防双花，零 `sorry`）：
    在时刻 `c.ts` 下，若所有在途调用均处于同一时刻且已占满全部新鲜单次凭证，
    则新的匹配调用 `c` 数学上必然被拦截。 -/
theorem reserve_consumeOnce_ttl_blocks_when_exhausted (id : String) (msg : Option String)
    (target need : Pattern) (invOpt : Option Pattern) (ttl : Nat)
    (xs : List Nat) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hsameTs : ∀ p ∈ pending, p.ts = c.ts)
    (hexh : countFreshTs ttl c.ts xs ≤ countMatchingCalls target pending) :
    checkRuleWithPending ⟨id, .requireSince target need none invOpt true (some ttl), msg⟩ (.tsBag xs) pending c = false := by
  obtain ⟨ys, hys, hcnt⟩ := applyPending_ttlConsume id msg target need invOpt ttl c.ts xs pending hsameTs
  unfold checkRuleWithPending
  rw [hys]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have hz : countFreshTs ttl c.ts ys = 0 := by omega
  exact (countFreshTs_eq_zero_iff_any_false ttl c.ts ys).mp hz

private def countFreshValTs (ttl nowTs : Nat) (v : Val) : List (Val × Nat) → Nat
  | [] => 0
  | (w, t) :: rest =>
    (if w == v && isFresh (some ttl) t nowTs then 1 else 0) + countFreshValTs ttl nowTs v rest

private theorem countFreshValTs_eq_zero_iff_any_false (ttl nowTs : Nat) (v : Val) (xs : List (Val × Nat)) :
    countFreshValTs ttl nowTs v xs = 0 ↔
      xs.any (fun (w, t) => w == v && isFresh (some ttl) t nowTs) = false := by
  induction xs with
  | nil => simp [countFreshValTs]
  | cons hd rest ih =>
    rcases hd with ⟨w, t⟩
    simp only [countFreshValTs, List.any_cons, Bool.or_eq_false_iff]
    cases hb : (w == v && isFresh (some ttl) t nowTs) <;> simp [ih]

private theorem countFreshValTs_removeOneFreshValTs_self (ttl nowTs : Nat) (v : Val) (xs : List (Val × Nat)) :
    countFreshValTs ttl nowTs v (removeOneFreshValTs ttl nowTs v xs) = countFreshValTs ttl nowTs v xs - 1 := by
  induction xs with
  | nil => rfl
  | cons hd rest ih =>
    rcases hd with ⟨w, t⟩
    unfold removeOneFreshValTs
    cases hb : (w == v && isFresh (some ttl) t nowTs) with
    | true =>
      simp only [↓reduceIte, countFreshValTs, hb]
      omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, countFreshValTs, hb, Nat.zero_add]
      exact ih

private theorem countFreshValTs_removeOneFreshValTs_ne (ttl nowTs : Nat) (v u : Val)
    (hne : v ≠ u) (xs : List (Val × Nat)) :
    countFreshValTs ttl nowTs v (removeOneFreshValTs ttl nowTs u xs) = countFreshValTs ttl nowTs v xs := by
  induction xs with
  | nil => rfl
  | cons hd rest ih =>
    rcases hd with ⟨w, t⟩
    unfold removeOneFreshValTs
    cases hwu : (w == u) with
    | false =>
      simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, countFreshValTs]
      rw [ih]
    | true =>
      have hwEq : w = u := eq_of_beq hwu
      have hwNeV : (w == v) = false := beq_false_of_ne (by rw [hwEq]; exact Ne.symm hne)
      cases hf : isFresh (some ttl) t nowTs with
      | true =>
        simp only [Bool.true_and, ↓reduceIte, countFreshValTs, hwNeV, Bool.false_and, Bool.false_eq_true, Nat.zero_add]
      | false =>
        simp only [Bool.true_and, Bool.false_eq_true, ↓reduceIte, countFreshValTs]
        rw [ih]

private theorem applyPending_boundTtlConsume (id : String) (msg : Option String)
    (target need : Pattern) (b : Binding) (invOpt : Option Pattern) (ttl nowTs : Nat)
    (v : Val) (xs : List (Val × Nat)) (pending : List Call)
    (hsameTs : ∀ p ∈ pending, p.ts = nowTs) :
    ∃ ys, applyPending ⟨id, .requireSince target need (some b) invOpt true (some ttl), msg⟩ (.valTsBag xs) pending = .valTsBag ys ∧
      countFreshValTs ttl nowTs v ys =
        countFreshValTs ttl nowTs v xs - countBoundMatchingCalls target b v pending := by
  induction pending generalizing xs with
  | nil => exact ⟨xs, rfl, by simp [countBoundMatchingCalls]⟩
  | cons p rest ih =>
    have hpTs : p.ts = nowTs := hsameTs p List.mem_cons_self
    have hrestTs : ∀ q ∈ rest, q.ts = nowTs := fun q hq => hsameTs q (List.mem_cons_of_mem _ hq)
    simp only [applyPending, List.foldl_cons, reserveRuleState, countBoundMatchingCalls]
    cases hm : matchesCall target p with
    | false =>
      simp only [Bool.false_eq_true, Bool.false_and, ↓reduceIte, Nat.zero_add]
      exact ih xs hrestTs
    | true =>
      simp only [Bool.true_and, ↓reduceIte, hpTs]
      cases hlu : b.getTarget p with
      | none =>
        have h0 : (Option.none == some v) = false := rfl
        simp only [h0, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
        exact ih xs hrestTs
      | some w =>
        obtain ⟨ys, hys, hcnt⟩ := ih (removeOneFreshValTs ttl nowTs w xs) hrestTs
        refine ⟨ys, hys, ?_⟩
        by_cases hvw : v = w
        · subst hvw
          rw [hcnt, countFreshValTs_removeOneFreshValTs_self]
          simp only [beq_self_eq_true, ↓reduceIte]
          omega
        · have hne : (some w == some v) = false := beq_false_of_ne (fun h => hvw (Option.some.inj h).symm)
          rw [hcnt, countFreshValTs_removeOneFreshValTs_ne ttl nowTs v w hvw]
          simp only [hne, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]

/-- 定理 R7（带字段/复合绑定 + TTL 时效的单次消费并发防双花，零 `sorry`）：
    同一实体 `v` 的全部新鲜单次凭证被同刻并发调用占满时，新的针对 `v` 的调用必然被拦。 -/
theorem reserve_consumeOnce_bound_ttl_blocks_when_exhausted (id : String) (msg : Option String)
    (target need : Pattern) (b : Binding) (invOpt : Option Pattern) (ttl : Nat)
    (v : Val) (xs : List (Val × Nat)) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hcarg : b.getTarget c = some v)
    (hsameTs : ∀ p ∈ pending, p.ts = c.ts)
    (hexh : countFreshValTs ttl c.ts v xs ≤ countBoundMatchingCalls target b v pending) :
    checkRuleWithPending ⟨id, .requireSince target need (some b) invOpt true (some ttl), msg⟩ (.valTsBag xs) pending c = false := by
  obtain ⟨ys, hys, hcnt⟩ := applyPending_boundTtlConsume id msg target need b invOpt ttl c.ts v xs pending hsameTs
  unfold checkRuleWithPending
  rw [hys]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hcarg]
  have hz : countFreshValTs ttl c.ts v ys = 0 := by omega
  exact (countFreshValTs_eq_zero_iff_any_false ttl c.ts v ys).mp hz

private theorem length_insertUnique_ge (w : Val) (xs : List Val) :
    xs.length ≤ (insertUnique w xs).length := by
  unfold insertUnique
  cases xs.contains w <;> simp

private theorem applyPending_distinctBy_monotone (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (xs : List Val) (pending : List Call) :
    ∃ ys, applyPending ⟨id, .limit target maxCount (.distinctBy k) resetBy, msg⟩ (.valSet xs) pending = .valSet ys ∧
      xs.length ≤ ys.length ∧
      (∀ w, ys.contains w = true →
        xs.contains w = true ∨ ∃ p ∈ pending, matchesCall target p = true ∧ p.args.lookup k = some w) := by
  induction pending generalizing xs with
  | nil => exact ⟨xs, rfl, Nat.le_refl _, fun _ hw => Or.inl hw⟩
  | cons p rest ih =>
    simp only [applyPending, List.foldl_cons, reserveRuleState]
    cases hm : matchesCall target p with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      obtain ⟨ys, hys, hlen, hmem⟩ := ih xs
      refine ⟨ys, hys, hlen, fun w hw => ?_⟩
      rcases hmem w hw with h1 | ⟨q, hq, hqm, hql⟩
      · exact Or.inl h1
      · exact Or.inr ⟨q, List.mem_cons_of_mem _ hq, hqm, hql⟩
    | true =>
      simp only [↓reduceIte]
      cases hlu : p.args.lookup k with
      | none =>
        obtain ⟨ys, hys, hlen, hmem⟩ := ih xs
        refine ⟨ys, hys, hlen, fun w hw => ?_⟩
        rcases hmem w hw with h1 | ⟨q, hq, hqm, hql⟩
        · exact Or.inl h1
        · exact Or.inr ⟨q, List.mem_cons_of_mem _ hq, hqm, hql⟩
      | some u =>
        obtain ⟨ys, hys, hlen, hmem⟩ := ih (insertUnique u xs)
        refine ⟨ys, hys, Nat.le_trans (length_insertUnique_ge u xs) hlen, fun w hw => ?_⟩
        rcases hmem w hw with h1 | ⟨q, hq, hqm, hql⟩
        · rw [contains_insertUnique] at h1
          simp only [Bool.or_eq_true, beq_iff_eq] at h1
          rcases h1 with rfl | hxs
          · exact Or.inr ⟨p, List.mem_cons_self, hm, hlu⟩
          · exact Or.inl hxs
        · exact Or.inr ⟨q, List.mem_cons_of_mem _ hq, hqm, hql⟩

/-- 定理 R8（去重爆炸半径 `distinctBy` 并发饱和必拦定理，零 `sorry`）：
    当已触及集合达到上限（或经并发预占后达到上限），任何尚未触及的新目标 `v` 必然被拦。 -/
theorem reserve_distinctBy_blocks_when_saturated (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (xs : List Val) (pending : List Call) (c : Call) (v : Val)
    (hmatch : matchesCall target c = true)
    (hcarg : c.args.lookup k = some v)
    (hnewXs : xs.contains v = false)
    (hnewPend : ∀ p ∈ pending, matchesCall target p = true → p.args.lookup k ≠ some v)
    (hsat : xs.length ≥ maxCount) :
    checkRuleWithPending ⟨id, .limit target maxCount (.distinctBy k) resetBy, msg⟩ (.valSet xs) pending c = false := by
  obtain ⟨ys, hys, hlen, hmem⟩ := applyPending_distinctBy_monotone id msg target maxCount k resetBy xs pending
  unfold checkRuleWithPending
  rw [hys]
  simp only [checkRuleFast, hmatch, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hcarg]
  have hnotIn : ys.contains v = false := by
    cases hcv : ys.contains v with
    | false => rfl
    | true =>
      rcases hmem v hcv with h1 | ⟨p, hp, hpm, hpl⟩
      · rw [hnewXs] at h1; cases h1
      · exact absurd hpl (hnewPend p hp hpm)
  have hnotLt : decide (ys.length < maxCount) = false := decide_eq_false (Nat.not_lt.mpr (Nat.le_trans hsat hlen))
  simp only [hnotIn, hnotLt, Bool.or_self]

private theorem applyPending_consecutiveSame_all (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (v : Val) (lp : Option Val) (n : Nat) (pending : List Call)
    (hall : ∀ p ∈ pending, matchesCall target p = true ∧ p.args.lookup k = some v) :
    applyPending ⟨id, .limit target maxCount (.consecutiveSame k) resetBy, msg⟩ (.streak lp n) pending =
      if pending.isEmpty then .streak lp n
      else .streak (some v) ((if lp == some v then n else 0) + pending.length) := by
  induction pending generalizing lp n with
  | nil => rfl
  | cons p rest ih =>
    have ⟨hm, hlu⟩ := hall p List.mem_cons_self
    have hrest := fun q hq => hall q (List.mem_cons_of_mem _ hq)
    simp only [applyPending, List.foldl_cons, reserveRuleState, hm, ↓reduceIte, hlu, nextStreakVal,
      List.isEmpty_cons, Bool.false_eq_true, List.length_cons]
    cases hlp : (lp == some v) with
    | true =>
      simp only [↓reduceIte]
      have hrec := ih (some v) (n + 1) hrest
      unfold applyPending at hrec
      rw [hrec]
      cases rest with
      | nil => simp
      | cons _ _ =>
        simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true]
        congr 1; omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hrec := ih (some v) 1 hrest
      unfold applyPending at hrec
      rw [hrec]
      cases rest with
      | nil => simp
      | cons _ _ =>
        simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true]
        congr 1; omega

/-- 定理 R9（连续同目标抗循环 `consecutiveSame` 并发熔断必拦定理，零 `sorry`）：
    若并发队列中的调用均针对同一目标 `v`，且累计连写深度达到 `maxCount`，
    则继续对 `v` 发起的新调用数学上必然被熔断拦截。 -/
theorem reserve_consecutiveSame_blocks_when_saturated (id : String) (msg : Option String)
    (target : Pattern) (maxCount : Nat) (k : String) (resetBy : Option Pattern)
    (v : Val) (lp : Option Val) (n : Nat) (pending : List Call) (c : Call)
    (hmatch : matchesCall target c = true)
    (hcarg : c.args.lookup k = some v)
    (hnonempty : pending ≠ [])
    (hall : ∀ p ∈ pending, matchesCall target p = true ∧ p.args.lookup k = some v)
    (hsat : (if lp == some v then n else 0) + pending.length ≥ maxCount) :
    checkRuleWithPending ⟨id, .limit target maxCount (.consecutiveSame k) resetBy, msg⟩ (.streak lp n) pending c = false := by
  have hne : pending.isEmpty = false := by cases pending with | nil => exact absurd rfl hnonempty | cons _ _ => rfl
  unfold checkRuleWithPending
  rw [applyPending_consecutiveSame_all id msg target maxCount k resetBy v lp n pending hall]
  simp only [hne, Bool.false_eq_true, ↓reduceIte, checkRuleFast, hmatch, Bool.not_true, hcarg, beq_self_eq_true, Bool.true_and]
  rw [decide_eq_true hsat]
  rfl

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
    | .requireSince _target need bindOpt _ consumeOnce ttlOpt =>
      let needDesc := renderTools need.tools
      let onceNote := if consumeOnce then " (single-use)" else ""
      let ttlNote := match ttlOpt with
        | some s => s!" (valid for {s}s)"
        | none => ""
      match bindOpt with
      | none =>
        s!"Before calling '{c.tool}', first satisfy '{needDesc}'{onceNote}{ttlNote}."
      | some b =>
        let validList := match st with
          | .valSet xs => xs
          | .valBag xs => xs
          | .valTsMap xs => xs.map Prod.fst
          | .valTsBag xs => xs.map Prod.fst
          | _ => []
        let availNote :=
          if validList.isEmpty then " Currently none are active."
          else s!" Currently active valid values: {renderVals validList}."
        match b.getTarget c with
        | some v =>
          s!"No active fresh successful '{needDesc}' has {b.earlierField.render} = {v.render}{onceNote}{ttlNote}.{availNote} " ++
          s!"Call '{needDesc}' first or use an active valid '{b.renderTarget}'."
        | none =>
          s!"'{c.tool}' must specify argument '{b.renderTarget}' matching {b.earlierField.render} of an active '{needDesc}'{ttlNote}.{availNote}"
    | .forbidAfter trigger _ clearedBy bindOpt =>
      let trigDesc := renderTools trigger.tools
      let clearNote := match clearedBy with
        | some cl => s!" Cleared only by '{renderTools cl.tools}'."
        | none => " This restriction persists for the session."
      match bindOpt with
      | none =>
        s!"'{c.tool}' is forbidden after '{trigDesc}' occurred.{clearNote}"
      | some b =>
        match b.getTarget c with
        | some v =>
          s!"'{c.tool}' with {b.renderTarget}={v.render} is forbidden because '{trigDesc}' tainted {b.earlierField.render}={v.render}.{clearNote}"
        | none =>
          s!"'{c.tool}' requires '{b.renderTarget}' for entity-scoped taint isolation rule '{r.id}' (fail-closed)."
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
      | .sumOf k =>
        let spent := match st with | .count n => n | _ => 0
        match callNumNat c k with
        | some amt =>
          s!"Aggregate budget exceeded on '{k}': spent {spent} + requested {amt} > cap {maxCount}.{resetNote}"
        | none =>
          s!"Aggregate budget rule requires a non-negative integer argument '{k}' (cap {maxCount}, spent {spent}).{resetNote}"
      | .totalPer sk =>
        let entries := match st with | .valCountMap xs => xs | _ => []
        match c.args.lookup sk with
        | some sv =>
          let cur := (entries.lookup sv).getD 0
          s!"Scoped call limit reached for '{c.tool}' with {sk}={sv.render} ({cur}/{maxCount}).{resetNote}"
        | none =>
          s!"Scoped call limit rule requires argument '{sk}' (cap {maxCount} per {sk}).{resetNote}"
      | .sumOfPer ak sk =>
        let entries := match st with | .valCountMap xs => xs | _ => []
        match callNumNat c ak, c.args.lookup sk with
        | some amt, some sv =>
          let spent := (entries.lookup sv).getD 0
          s!"Scoped budget exceeded on '{ak}' for {sk}={sv.render}: spent {spent} + requested {amt} > cap {maxCount}.{resetNote}"
        | none, _ =>
          s!"Scoped budget rule requires a non-negative integer argument '{ak}' (cap {maxCount} per {sk}).{resetNote}"
        | _, none =>
          s!"Scoped budget rule requires grouping argument '{sk}' (cap {maxCount} per {sk}).{resetNote}"
    | .deny _ =>
      s!"'{c.tool}' with these arguments is unconditionally denied by rule '{r.id}'."
    | .obligate trigger fulfill _ bindOpt =>
      let trigDesc := renderTools trigger.tools
      let fulDesc := renderTools fulfill.tools
      match bindOpt with
      | none =>
        s!"Unfulfilled obligation before '{c.tool}': '{trigDesc}' occurred, so you must complete '{fulDesc}' before finishing."
      | some _ =>
        let pending := match st with | .valSet xs => xs | _ => []
        s!"Unfulfilled resource obligation before '{c.tool}': complete '{fulDesc}' for remaining active handle(s) {renderVals pending}."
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
  if !pending.isEmpty && c.tool == "$lifecycle:stop" then
    [("meta:pending", s!"Resolve {pending.length} pending execution(s) before stopping.")]
  else ((rules.zip sts).filter fun (r, st) => !checkRuleWithPending r st pending c).map fun (r, st) =>
    (r.id, hintFast r (applyPending r st pending) c)

theorem explainFastWithPending_nil_iff (rules : List Rule) (sts : FastState) (pending : List Call) (c : Call) :
    explainFastWithPending rules sts pending c = [] ↔ checkFastWithPending rules sts pending c = true := by
  unfold explainFastWithPending checkFastWithPending
  split <;> simp [*, List.all_eq_true, List.filter_eq_nil_iff]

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
    | .forbidAfter _ _ _ none, .flag true =>
      some s!"{r.id}: ACTIVE(restricted)"
    | .forbidAfter _ _ _ (some _), .valSet xs =>
      if xs.isEmpty then none else some s!"{r.id}: TAINTED={renderVals xs}"
    | .requireSince _ _ none _ false none, .flag true =>
      some s!"{r.id}: ready"
    | .requireSince _ _ none _ false (some ttl), .optTs (some t) =>
      some s!"{r.id}: ready(ts={t}, ttl={ttl}s)"
    | .requireSince _ _ none _ true none, .count n =>
      if n > 0 then some s!"{r.id}: credits={n}" else none
    | .requireSince _ _ none _ true (some ttl), .tsBag xs =>
      if xs.isEmpty then none else some s!"{r.id}: credits={xs.length}(ttl={ttl}s)"
    | .requireSince _ _ (some _) _ false none, .valSet xs =>
      if xs.isEmpty then none else some s!"{r.id}: valid={renderVals xs}"
    | .requireSince _ _ (some _) _ false (some ttl), .valTsMap xs =>
      if xs.isEmpty then none else some s!"{r.id}: valid={renderVals (xs.map Prod.fst)}(ttl={ttl}s)"
    | .requireSince _ _ (some _) _ true none, .valBag xs =>
      if xs.isEmpty then none else some s!"{r.id}: credits={renderVals xs}"
    | .requireSince _ _ (some _) _ true (some ttl), .valTsBag xs =>
      if xs.isEmpty then none else some s!"{r.id}: credits={renderVals (xs.map Prod.fst)}(ttl={ttl}s)"
    | .limit _ maxCount .total _, .count n =>
      if n > 0 then some s!"{r.id}: {n}/{maxCount}" else none
    | .limit _ maxCount (.distinctBy _) _, .valSet xs =>
      if xs.isEmpty then none else some s!"{r.id}: {xs.length}/{maxCount} distinct"
    | .limit _ maxCount (.consecutiveSame _) _, .streak (some v) n =>
      if n >= 2 then some s!"{r.id}: streak({v.render})={n}/{maxCount}" else none
    | .limit _ maxCount (.sumOf k) _, .count spent =>
      if spent > 0 then some s!"{r.id}: sum({k})={spent}/{maxCount}" else none
    | .limit _ maxCount (.totalPer sk) _, .valCountMap xs =>
      if xs.isEmpty then none
      else
        let items := xs.map fun (v, n) => s!"{v.render}={n}/{maxCount}"
        some s!"{r.id}: per({sk})[{String.intercalate ", " items}]"
    | .limit _ maxCount (.sumOfPer ak sk) _, .valCountMap xs =>
      if xs.isEmpty then none
      else
        let items := xs.map fun (v, n) => s!"{v.render}={n}/{maxCount}"
        some s!"{r.id}: sum({ak}) per({sk})[{String.intercalate ", " items}]"
    | .obligate _ _ _ none, .flag true =>
      some s!"{r.id}: PENDING_OBLIGATION"
    | .obligate _ _ _ (some _), .valSet xs =>
      if xs.isEmpty then none else some s!"{r.id}: UNCLOSED={renderVals xs}"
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

/-- A structural warning only. A Meta workflow also checks the actual
ordered transitions, predicates, contracts and admissibility of every step. -/
private def reachableWorkflowStates (initial : String)
    (ts : List WorkflowTransition) : List String := Id.run do
  let mut seen := [initial]
  for _ in [:ts.length] do
    let size := seen.length
    for t in ts do
      if (t.fromState == "*" || seen.contains t.fromState) && !seen.contains t.toState then
        seen := t.toState :: seen
    if seen.length == size then break
  return seen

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
        let knownStates := reachableWorkflowStates initial transitions
        forbidInState.filterMap fun (stName, _) =>
          if stName != "*" && !knownStates.contains stName then
            some { severity := "warning", code := "unreachableWorkflowState", ruleId := r.id,
                   message := s!"Workflow rule '{r.id}' forbids calls in unreachable state '{stName}'." }
          else none
      | .requireSince target need _ _ _ ttlOpt =>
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
        let w3 := match ttlOpt with
          | some 0 =>
            [{ severity := "warning", code := "zeroTtl", ruleId := r.id,
               message := s!"Rule '{r.id}' has validForSecs=0 (witness expires after 0s)." }]
          | _ => []
        w1 ++ w2 ++ w3
      | .forbidAfter _ _ _ _ => []
      | .obligate _ fulfill _ _ =>
        let blockedFul := rules.any fun other =>
          match other.kind with
          | .deny dPat =>
            dPat.pred == .tt && !fulfill.tools.isEmpty &&
            fulfill.tools.all (fun ft => matchesTool dPat.tools ft)
          | _ => false
        if blockedFul then
          [{ severity := "error", code := "deadlockedObligation", ruleId := r.id,
             message := s!"Obligation rule '{r.id}' requires '{renderTools fulfill.tools}', which is unconditionally denied by another rule." }]
        else []
    acc ++ fs
  ) []
  if rules.isEmpty then
    [{ severity := "error", code := "emptyPolicy", ruleId := "", message := "A policy needs at least one executable rule." }]
  else emptyIds ++ dupIds ++ perRule

/-! Policy-level constraints. Metarules are checked on the actual expanded Rule IR.
    A witness must cover the whole named tool, not just a conditional branch.
    Exact evidence sources exclude implicit wildcards and extra alternatives. -/
/-- A tool inventory is part of the checked input. Rust computes the
projection for diagnostics. Lean independently checks the selected group. -/
structure ToolDeclaration where
  name : String
  version : String
  effect : String
  inputs : List String
  outputs : List String
  success : String
  inputTypes : List (String × String) := []
  outputTypes : List (String × String) := []
  successWhen : Pred := .tt
  deriving Repr

private def validTypes (keys : List String) (types : List (String × String)) : Bool :=
  let names := types.map Prod.fst
  names.eraseDups.length == names.length &&
    types.all (fun (k, t) => keys.contains k && ["string", "int", "bool", "id"].contains t)

private def declaredAtom (d : ToolDeclaration) : AtomicField → Bool
  | .arg k => d.inputs.contains k
  | .out k => d.outputs.contains k

private def declaredField (d : ToolDeclaration) : Field → Bool
  | .arg k => d.inputs.contains k
  | .out k => d.outputs.contains k
  | .composite fs => !fs.isEmpty && fs.all (declaredAtom d)

/-- Types restrict what a predicate can observe. Comparisons against a literal
of a different kind are errors, including those underneath negation. -/
private def declaredValue (d : ToolDeclaration) (f : Field) (v : Val) : Bool :=
  let ty := match f with
    | .arg k => d.inputTypes.lookup k
    | .out k => d.outputTypes.lookup k
    | .composite _ => none
  declaredField d f && match ty, v with
    | none, _ | some "string", .str _ | some "int", .num _
    | some "bool", .bool _ | some "id", .str _ | some "id", .num _ => true
    | _, _ => false

/-- All potential sources of a declared argument must agree on its shape. -/
private def declaredPredicate (d : ToolDeclaration) : Pred → Bool
  | .tt => true
  | .and a b | .or a b => declaredPredicate d a && declaredPredicate d b
  | .not a => declaredPredicate d a
  | .atom a =>
    match a with
    | .eq f v | .ne f v => declaredValue d f v
    | .startsWith f _ | .endsWith f _ | .contains f _ | .matches f _ =>
      declaredValue d f (.str "")
    | .inList f vs => !vs.isEmpty && vs.all (declaredValue d f)
    | .gt f _ | .ge f _ | .lt f _ | .le f _ => declaredValue d f (.num 0)
    | .existsKey f => declaredField d f
    | .distinct fs => fs.all (declaredAtom d)

/-- Apply the inventory to regular rules as well as Meta witnesses. A predicate
on a call can inspect input arguments only. A host signal has no tool schema. -/
private def knownPattern (ds : List ToolDeclaration) (p : Pattern) (pre : Bool)
    (fields : List Field) : Bool :=
  p.tools.all (fun n =>
    if n.startsWith "$host:" then !pre && n.length > 6
    else if n.startsWith "$lifecycle:" then
      pre && n == "$lifecycle:stop" && fields.isEmpty && p.pred == .tt
    else ds.isEmpty || ds.any (fun d => matchesToolPat n d.name)) &&
  ds.all fun d =>
    let visible := if pre then { d with outputs := [], outputTypes := [] } else d
    !matchesTool p.tools d.name ||
      (declaredPredicate visible p.pred && fields.all (declaredField visible))

private def targetRefs (b : Option Binding) : List Field :=
  match b with
  | none => []
  | some v => if v.targetFields.isEmpty then [.arg v.targetArg] else v.targetFields.map Field.arg

private def limitRefs : LimitMode → List Field
  | .total => []
  | .sumOfPer k s => [.arg k, .arg s]
  | .totalPer k | .distinctBy k | .consecutiveSame k | .sumOf k => [.arg k]

def ruleDeclared (ds : List ToolDeclaration) (r : Rule) : Bool :=
  let known := knownPattern ds
  let prior := fun b : Option Binding => (b.map (·.earlierField)).toList
  let reset := fun b : Option Binding => (b.bind (·.invalidateField)).toList
  let optional := fun p : Option Pattern => fun fs : List Field =>
    p.all (fun pat => known pat false fs)
  match r.kind with
  | .deny p => known p true []
  | .limit p _ mode inv => known p true (limitRefs mode) && optional inv []
  | .requireSince target need b inv _ _ =>
    known target true (targetRefs b) && known need false (prior b) && optional inv (reset b)
  | .forbidAfter tr target cl b =>
    known target true (targetRefs b) && known tr false (prior b) && optional cl (reset b)
  | .obligate tr fulfill gate b =>
    let fs := if (reset b).isEmpty then targetRefs b else reset b
    known tr false (prior b) && known fulfill false fs && known gate true []
  | .workflow _ ts fs =>
    ts.all (fun t => known t.onEvent false []) && fs.all (fun s => known s.2 true [])

/-- A direct completion requirement cannot be satisfied by an empty
history, a failed operation, or an unrelated result. This covers the global,
non-consuming, untimed result gate, including its response predicate. -/
theorem completion_requires_success (rules : List Rule) (hist : List Event)
    (gate : Call) (target need : Pattern) (inv : Option Pattern) (r : Rule)
    (member : r ∈ rules) (kind : r.kind = .requireSince target need none inv false none)
    (required : need.requireOk = true) (matchesGate : matchesCall target gate = true)
    (permitted : allowed rules hist gate = true) :
    ∃ e ∈ hist, e.ok = true ∧ matchesEvent need e = true := by
  have found : specSinceFlag need inv hist = true := by
    have single := List.all_eq_true.mp permitted r member
    simpa [check, kind, matchesGate] using single
  clear permitted
  induction hist with
  | nil => simp [specSinceFlag] at found
  | cons e es ih =>
    simp only [specSinceFlag] at found
    split at found
    · contradiction
    · split at found
      · rename_i h
        refine ⟨e, List.mem_cons_self, ?_, h⟩
        simp only [matchesEvent, required, Bool.not_true, Bool.false_or,
          Bool.and_eq_true] at h
        exact h.1.1
      · obtain ⟨x, hx, success⟩ := ih found
        exact ⟨x, List.mem_cons_of_mem _ hx, success⟩

theorem closed_rule_inventory (ds : List ToolDeclaration) (rs : List Rule)
    (valid : rs.all (ruleDeclared ds) = true) (r : Rule) (member : r ∈ rs) :
    ruleDeclared ds r = true :=
  List.all_eq_true.mp valid r member

def validDeclaration (d : ToolDeclaration) : Bool :=
  !d.name.isEmpty && !d.version.isEmpty &&
  ["read", "write", "external", "evidence"].contains d.effect &&
  ["ok", "success", "exit_code", "mcp"].contains d.success &&
  (!(["external", "evidence"].contains d.effect) || !d.outputs.isEmpty) &&
  validTypes d.inputs d.inputTypes && validTypes d.outputs d.outputTypes &&
  declaredPredicate d d.successWhen &&
  d.inputs.eraseDups.length == d.inputs.length && d.outputs.eraseDups.length == d.outputs.length


private def fitsFields (fs : Fields) (keys : List String) (types : List (String × String)) : Bool :=
  keys.all fun k =>
    let ty := types.lookup k
    match fs.lookup k with
    | none => false
    | some (.str s) =>
        !s.trimAscii.isEmpty && (ty.isNone || ty == some "string" || ty == some "id")
    | some (.num n) =>
        ty.isNone || ty == some "int" || (ty == some "id" && decide (0 ≤ n))
    | some (.bool _) => !k.endsWith "Id" && (ty.isNone || ty == some "bool")

/-- The host first authenticates the raw success indicator. Lean checks the
declared facts, scope and business predicate on the resulting event. -/
def contractInputs (d : ToolDeclaration) (c : Call) : Bool :=
  d.name == c.tool && fitsFields c.args d.inputs d.inputTypes &&
    c.args.all (fun kv => d.inputs.contains kv.1 ||
      (d.name == "Write" && kv.1 == "file_exists") ||
      (kv.1 == "host" && d.inputs.contains "url" &&
        ["new_page", "navigate_page", "browser_navigate", "fetch", "WebFetch", "http_fetch", "http_request"].contains d.name))

theorem contract_rejects_unknown_argument (d : ToolDeclaration) (c : Call) (k : String) (v : Val)
    (present : (k,v) ∈ c.args) (unknown : d.inputs.contains k = false)
    (notHost : k ≠ "host") (notDerived : k ≠ "file_exists") :
    contractInputs d c = false := by
  cases yes : contractInputs d c with
  | false => rfl
  | true =>
    simp only [contractInputs, Bool.and_eq_true, List.all_eq_true] at yes
    have found := yes.2 _ present
    simp [notHost, notDerived] at found
    simp [found] at unknown

def contractSuccess (d : ToolDeclaration) (e : Event) : Bool :=
  e.ok && contractInputs d e.call && fitsFields e.out d.outputs d.outputTypes &&
    d.inputs.all (fun k => !d.outputs.contains k || e.call.args.lookup k == e.out.lookup k) &&
    evalPred e d.successWhen

theorem contract_success_requires_verdict (d : ToolDeclaration) (e : Event)
    (h : contractSuccess d e = true) : e.ok = true ∧ evalPred e d.successWhen = true := by
  simp only [contractSuccess, Bool.and_eq_true] at h
  exact ⟨h.1.1.1.1, h.2⟩

/-- Lists are canonical, ascending adapter observations. A full opening
receipt is the previous inventory plus exactly one fresh identity. Only a
stable-ID adapter can authenticate a single-ID delta. -/
def pageOpenValid (initialized stableDelta : Bool) (live retired : List Nat)
    (listed : Option (List Nat)) (claimed : Option Nat) (page : Nat) : Bool :=
  initialized && !live.contains page && !retired.contains page &&
  (claimed.isNone || claimed == some page) &&
  match listed with
  | none => stableDelta && claimed == some page
  | some ids => ids.contains page && ids.erase page == live

theorem page_open_fresh (initialized stableDelta : Bool) (live retired : List Nat)
    (listed : Option (List Nat)) (claimed : Option Nat) (page : Nat)
    (h : pageOpenValid initialized stableDelta live retired listed claimed page = true) :
    initialized = true ∧ page ∉ live ∧ page ∉ retired := by
  simp only [pageOpenValid, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1, by simpa using h.1.1.1.2, by simpa using h.1.1.2⟩

theorem page_open_exact_delta (initialized stableDelta : Bool)
    (live retired ids : List Nat) (claimed : Option Nat) (page : Nat)
    (h : pageOpenValid initialized stableDelta live retired (some ids) claimed page = true) :
    page ∈ ids ∧ ids.erase page = live := by
  simp only [pageOpenValid, Bool.and_eq_true] at h
  exact ⟨List.contains_iff_mem.mp h.2.1, eq_of_beq h.2.2⟩

theorem page_open_requires_authority (initialized stableDelta : Bool)
    (live retired : List Nat) (claimed : Option Nat) (page : Nat)
    (h : pageOpenValid initialized stableDelta live retired none claimed page = true) :
    stableDelta = true ∧ claimed = some page := by
  simp only [pageOpenValid, Bool.and_eq_true] at h
  exact ⟨h.2.1, eq_of_beq h.2.2⟩

structure MetaRule where
  id : String
  targets : List String
  kind : String
  forEffect : String := ""
  evidence : List String := []
  binding : Option Binding := none
  consumeOnce : Bool := false
  maxAge : Option Nat := none
  ceiling : Option Nat := none
  evidencePred : Option Pred := none
  allowedClears : List String := []
  inState : Option String := none
  -- Optional chronological trace for guarded transitions and prerequisite calls.
  witness : Option (List Event) := none
  deriving Repr

private def metaTarget (t : String) (p : Pattern) : Bool :=
  p.pred == .tt && matchesTool p.tools t

private def metaSource (m : MetaRule) (p : Pattern) : Bool :=
  p.requireOk &&
  (m.evidence.isEmpty || (!p.tools.isEmpty && p.tools.all (fun s => m.evidence.contains s))) &&
  (m.evidencePred.isNone || m.evidencePred == some p.pred)

private def metaBinding (m : MetaRule) (b : Option Binding) : Bool :=
  match m.binding, b with
  | none, _ => true
  | some x, some y =>
    x.earlierField == y.earlierField && x.targetArg == y.targetArg && x.targetFields == y.targetFields
  | _, _ => false

/-- A trigger must cover every required source. Allowlisting alternatives has
the opposite polarity for prerequisite evidence. A narrower trigger is unsafe. -/
def metaForbid (m : MetaRule) (tr : Pattern) (clear : Option Pattern)
    (binding : Option Binding) : Bool :=
  tr.requireOk && tr.pred == m.evidencePred.getD .tt &&
  m.evidence.all (matchesTool tr.tools) &&
  metaBinding m binding && m.binding.isSome == binding.isSome &&
  match clear with
  | none => true
  | some cl =>
    !cl.tools.isEmpty && cl.requireOk && cl.pred == .tt &&
    cl.tools.all (fun name =>
      "$host:".toList.isPrefixOf name.toList && name != "$host:" && !name.toList.contains '*' &&
      m.allowedClears.contains name && !matchesTool tr.tools name) &&
    m.binding == binding

theorem forbid_requires_explicit_clear (m : MetaRule) (tr cl : Pattern) (b : Option Binding)
    (h : metaForbid m tr (some cl) b = true) (name : String) (hn : name ∈ cl.tools) :
    name ∈ m.allowedClears ∧ matchesTool tr.tools name = false := by
  simp only [metaForbid, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at h
  have hc := h.2.1.2 name hn
  exact ⟨List.contains_iff_mem.mp hc.1.2, hc.2⟩

/-- History is newest first. Every step must be allowed at the moment it
occurs, including constraints imposed by other rules and declared contracts. -/
def executableHistory (rules : List Rule) (tools : List ToolDeclaration) : List Event → Bool
  | [] => true
  | e :: older =>
    executableHistory rules tools older &&
    !e.call.tool.isEmpty && !e.call.tool.toList.contains '*' && e.ok &&
    decide ((older.head?.map (·.ts)).getD 0 ≤ e.call.ts) && decide (e.call.ts ≤ e.ts) &&
    (tools.isEmpty || "$host:".toList.isPrefixOf e.call.tool.toList ||
      tools.any (fun d => contractSuccess d e)) &&
    allowed rules older e.call

/-- Generate a small set of candidate traces for plain transitions. The
semantic check below replays every candidate. A user trace can supply data,
cycles, wildcard instances and prerequisites the search cannot infer. -/
private def workflowCandidates (rules : List Rule) (tools : List ToolDeclaration)
    (initial : String) (ts : List WorkflowTransition) : List (List Event) := Id.run do
  let mut seen := [initial]
  let mut paths : List (List Event) := [[]]
  let mut queue := [(initial, ([] : List Event))]
  for _ in [:ts.length + 1] do
    let (state, hist) :: rest := queue | break
    queue := rest
    for t in ts do
      if t.fromState != "*" && t.fromState != state then continue
      for name in t.onEvent.tools do
        let e : Event := {call := {tool := name, args := []}, ok := true, out := []}
        let dst := wfStep ts state e
        if seen.contains dst || !executableHistory rules tools (e :: hist) then continue
        seen := dst :: seen
        paths := (e :: hist) :: paths
        queue := queue ++ [(dst, e :: hist)]
  return paths

def workflowWitness (rules : List Rule) (tools : List ToolDeclaration)
    (m : MetaRule) (t : String) (r : Rule) (initial : String)
    (ts : List WorkflowTransition) (fs : List (String × Pattern)) : Bool :=
  let candidates := match m.witness with
    | some es => [es.reverse]
    | none => workflowCandidates rules tools initial ts
  candidates.any fun hist =>
    let current := specWfState initial ts hist
    executableHistory rules tools hist &&
    (m.inState.isNone || m.inState == some current) &&
    fs.any (fun (st, p) => (st == "*" || st == current) && metaTarget t p) &&
    !check r hist {tool := t, args := []}

theorem workflow_witness_rejects (rules : List Rule) (tools : List ToolDeclaration)
    (m : MetaRule) (t : String) (r : Rule) (initial : String)
    (ts : List WorkflowTransition) (fs : List (String × Pattern))
    (h : workflowWitness rules tools m t r initial ts fs = true) :
    ∃ hist, executableHistory rules tools hist = true ∧
      check r hist {tool := t, args := []} = false := by
  simp only [workflowWitness, List.any_eq_true, Bool.and_eq_true, Bool.not_eq_true'] at h
  obtain ⟨hist, _, test⟩ := h
  exact ⟨hist, test.1.1.1, test.2⟩

def metaWitness (rules : List Rule) (tools : List ToolDeclaration)
    (m : MetaRule) (t : String) (r : Rule) : Bool :=
  match r.kind with
  | .requireSince target need b _ once ttl =>
    m.kind == "requireSince" && metaTarget t target && metaSource m need && metaBinding m b &&
    (!m.consumeOnce || once) &&
    (match m.maxAge, ttl with | none, _ => true | some x, some y => y <= x | _, _ => false)
  | .deny target => m.kind == "deny" && metaTarget t target
  | .limit target n mode reset =>
    m.kind == "limit" && metaTarget t target &&
      (match m.ceiling with
       | none => true
       | some x => mode == .total && reset.isNone && n <= x)
  | .obligate trigger fulfill gate b =>
    m.kind == "obligate" && metaTarget t trigger && metaSource m fulfill && metaBinding m b &&
    metaTarget "$lifecycle:stop" gate
  | .forbidAfter trigger forbidden clearedBy b =>
    m.kind == "forbidAfter" && metaTarget t forbidden && metaForbid m trigger clearedBy b
  | .workflow initial ts fs =>
    m.kind == "workflow" && workflowWitness rules tools m t r initial ts fs

def metaSatisfied (rules : List Rule) (m : MetaRule) (tools : List ToolDeclaration := []) : Bool :=
  !m.targets.isEmpty && m.targets.all (fun t => rules.any (metaWitness rules tools m t))

theorem meta_requires_witness (rules : List Rule) (tools : List ToolDeclaration) (m : MetaRule)
    (h : metaSatisfied rules m tools = true) (t : String) (ht : t ∈ m.targets) :
    ∃ r ∈ rules, metaWitness rules tools m t r = true := by
  simp only [metaSatisfied, Bool.and_eq_true, List.all_eq_true, List.any_eq_true] at h
  exact h.2 t ht

def metaSelection (tools : List ToolDeclaration) (m : MetaRule) : Bool :=
  if m.forEffect.isEmpty then true else
    tools.all (fun d => d.effect != m.forEffect || m.targets.contains d.name) &&
    m.targets.all (fun t => tools.any (fun d => d.name == t && d.effect == m.forEffect))

theorem effect_requires_witness (tools : List ToolDeclaration) (rules : List Rule) (m : MetaRule)
    (selected : metaSelection tools m = true) (verified : metaSatisfied rules m tools = true)
    (effect : m.forEffect.isEmpty = false) (tool : ToolDeclaration)
    (member : tool ∈ tools) (same : tool.effect = m.forEffect) :
    ∃ r ∈ rules, metaWitness rules tools m tool.name r = true := by
  apply meta_requires_witness rules tools m verified
  simp only [metaSelection, effect, Bool.false_eq_true, ite_false, Bool.and_eq_true,
    List.all_eq_true] at selected
  have found := selected.1 tool member
  simpa [same] using found

/-- A declared binding must be available on both sides. Trusted host
signals have a separate authority and are not agent-callable declarations. -/
private def declaredMetaFields (m : MetaRule) (d : ToolDeclaration) : Bool :=
  let earlier := if m.kind == "obligate" then m.targets else m.evidence
  let later := if m.kind == "obligate" then m.evidence else m.targets
  (!m.evidence.contains d.name || declaredPredicate d (m.evidencePred.getD .tt)) &&
  match m.binding with
  | none => true
  | some b =>
    let keys := if b.targetFields.isEmpty then [b.targetArg] else b.targetFields
    (!earlier.contains d.name || declaredField d b.earlierField) &&
    (!later.contains d.name || keys.all d.inputs.contains)

/-! A finite progress check for closed inventories of tool-name-only rules.
    Stops are gates, not successful tool calls. For richer predicates, resource
    keys, counters or time, report the limitation instead of claiming progress.
    The frontier and backward reachability both use the same Lean fast semantics. -/

private def plain (p : Pattern) : Bool :=
  p.pred == .tt && p.tools.all fun n => !n.startsWith "$host:" && !n.contains '*'

private def nameRule (r : Rule) : Bool :=
  match r.kind with
  | .requireSince t n none i false none => plain t && plain n && i.all plain
  | .obligate t f g none => plain t && plain f && plain g
  | .forbidAfter t f c none => plain t && plain f && c.all plain
  | .deny t => plain t
  | .workflow _ ts fs => ts.all (fun t => plain t.onEvent) && fs.all (fun f => plain f.2)
  | _ => false

private def stopGate : Call := {tool := "$lifecycle:stop", args := []}

def progressSuccessors (rules : List Rule) (names : List String) (s : FastState) :
    List (String × FastState) :=
  names.filterMap fun name =>
    let c : Call := {tool := name, args := []}
    if checkFast rules s c then some (name, stepFast rules s {call := c, ok := true, out := []})
    else none

/-- Reverse closure cannot lose a successor of a state it classifies as stuck. -/
def closedTrap (rules : List Rule) (names : List String) (bad : List FastState) : Bool :=
  bad.all fun s => !checkFast rules s stopGate &&
    (progressSuccessors rules names s).all fun p => bad.contains p.2

inductive ProgressPath (rules : List Rule) (names : List String) : FastState → Prop where
  | stop {s} : checkFast rules s stopGate = true → ProgressPath rules names s
  | step {s next name} : (name, next) ∈ progressSuccessors rules names s →
      ProgressPath rules names next → ProgressPath rules names s

theorem closed_trap_never_stops (rules : List Rule) (names : List String) (bad : List FastState)
    (closed : closedTrap rules names bad = true) (s : FastState) (inside : s ∈ bad) :
    ¬ ProgressPath rules names s := by
  intro path
  simp only [closedTrap, List.all_eq_true, Bool.and_eq_true, Bool.not_eq_true',
    List.contains_iff_mem] at closed
  induction path with
  | stop h =>
    have hc := (closed _ inside).1
    simp [h] at hc
  | step next _ ih => exact ih ((closed _ inside).2 _ next)

/-- Each state records one reachable prefix in reverse order. A cap limits the
static analysis cost and is always surfaced as inconclusive. -/
def progressCheck (rules : List Rule) (ds : List ToolDeclaration) : Except String String := do
  -- Any of the six rule forms may constrain the terminal action.
  let constrains := fun p : Pattern => matchesTool p.tools stopGate.tool
  for r in rules do
    if let .deny p := r.kind then
      if p.pred == .tt && constrains p then
        throw s!"Rule '{r.id}' denies every Stop."
  if !rules.any (fun r => match r.kind with
      | .obligate _ _ gate _ | .requireSince gate .. | .deny gate
      | .forbidAfter _ gate .. | .limit gate .. => constrains gate
      | .workflow _ _ fs => fs.any (fun f => constrains f.2)) then
    return "no Stop constraints"
  if ds.isEmpty || !rules.all nameRule || ds.any (fun d => d.successWhen != .tt) then
    return "not checked (requires closed name-only rules)"
  let names := ds.map (·.name)
  let mut queue : Array (FastState × List String) := #[(initFast rules, [])]
  let mut edges : Array (List FastState) := #[]
  for i in [:256] do
    let some (s, rev) := queue[i]? | break
    let children := progressSuccessors rules names s
    edges := edges.push (children.map Prod.snd)
    for (n, child) in children do
      if !queue.any (fun p => p.1 == child) then
        if queue.size >= 256 then return "inconclusive (state cap 256)"
        queue := queue.push (child, n :: rev)
  let mut good := (queue.toList.map Prod.fst).filter (fun s => checkFast rules s stopGate)
  for _ in [:queue.size] do
    let before := good.length
    for (p, next) in queue.toList.zip edges.toList do
      if !good.contains p.1 && next.any (fun s => good.contains s) then
        good := p.1 :: good
    if before == good.length then break
  let stuck := queue.toList.filter (fun p => !good.contains p.1)
  if let some (_, rev) := stuck.head? then
    if !closedTrap rules names (stuck.map Prod.fst) then
      throw "Invalid progress certificate"
    let path := if rev.isEmpty then "start" else String.intercalate " -> " rev.reverse
    throw s!"No path to Stop after {path}. Check circular prerequisites and permanently blocked obligations."
  return s!"Stop reachable from all {queue.size} name-only states (successful calls)"

def validateMeta (rules : List Rule) (ms : List MetaRule)
    (tools : List ToolDeclaration := []) : Except String Unit := do
  let mut registered : List String := []
  for tool in tools do
    if !validDeclaration tool || registered.contains tool.name then
      throw s!"Invalid or duplicate tool declaration '{tool.name}'."
    registered := tool.name :: registered
  let mut seen := rules.map (·.id)
  for m in ms do
    if m.id.isEmpty || seen.contains m.id then throw s!"Duplicate or empty meta ID '{m.id}'."
    seen := m.id :: seen
    if m.targets.any (fun n => n.isEmpty || n.contains '*') ||
        m.evidence.any (fun n => n.isEmpty || n.contains '*') ||
        m.allowedClears.any (fun n => !n.startsWith "$host:" || n == "$host:" || n.contains '*') then
      throw s!"Meta '{m.id}' requires explicit tool and signal names."
    if m.kind == "forbidAfter" && m.evidence.isEmpty then
      throw s!"Meta '{m.id}' requires at least one trigger in evidence."
    if m.evidence.any (fun n => n.startsWith "$lifecycle:") ||
       m.targets.any (fun n => n.startsWith "$lifecycle:" &&
          (n != "$lifecycle:stop" || m.kind == "obligate")) then
      throw s!"Meta '{m.id}' may constrain Stop as a gate, never as prior evidence."
    if !tools.isEmpty && (m.targets ++ m.evidence).any
        (fun n => n != "$lifecycle:stop" && !n.startsWith "$host:" && !registered.contains n) then
      throw s!"Meta '{m.id}' refers to an undeclared tool."
    if !tools.all (declaredMetaFields m) then
      throw s!"Meta '{m.id}' requires fields absent from a declared tool contract."
    if !metaSelection tools m then
      throw s!"Meta '{m.id}' target selection disagrees with the declared effect inventory."
    if !metaSatisfied rules m tools then
      let missing := m.targets.filter fun t => !(rules.any (metaWitness rules tools m t))
      throw s!"Meta '{m.id}' requires {m.kind} coverage for {missing}. Check target and evidence coverage, binding, predicate, authorized clears, executable workflow witness, budget, freshness and consumption."


/-- Source clauses carry executable acceptance examples, with the most recent
event first in the reference semantics. The negative must be rejected by the
named rule, even if another rule also blocks it. -/
structure ClauseCase where
  history : List Event
  call : Call

structure Clause where
  id : String
  intent : String
  facts : List String
  ruleId : String
  positive : ClauseCase
  negative : ClauseCase

/-- All named facts must be observable in at least one of the two cases.
This is a check on the supplied data, not a proof of source-language meaning. -/
def ClauseCase.hasFact (sample : ClauseCase) (key : String) : Bool :=
  key == "tool" || (key == "count" && !sample.history.isEmpty) ||
  sample.call.tool == key || (sample.call.args.lookup key).isSome ||
  sample.history.any fun ev => ev.call.tool == key ||
    (ev.call.args.lookup key).isSome || (ev.out.lookup key).isSome

def Clause.factsPresent (c : Clause) : Bool :=
  c.facts.all fun key => !key.isEmpty && (c.positive.hasFact key || c.negative.hasFact key)

/-- Examples may include failed calls. These still need a valid check
and cannot publish successful result fields. -/
private def clauseHistory (rules : List Rule) (tools : List ToolDeclaration) : List Event → Bool
  | [] => true
  | e :: hist =>
    clauseHistory rules tools hist &&
    !e.call.tool.isEmpty && !e.call.tool.toList.contains '*' &&
    decide ((hist.head?.map (·.ts)).getD 0 ≤ e.call.ts) && decide (e.call.ts ≤ e.ts) &&
    (e.ok || e.out.isEmpty) &&
    (tools.isEmpty || "$host:".toList.isPrefixOf e.call.tool.toList ||
      tools.any (fun d => if e.ok then contractSuccess d e else contractInputs d e.call)) &&
    allowed rules hist e.call

def ClauseCase.executable (s : ClauseCase) (rules : List Rule)
    (tools : List ToolDeclaration) : Bool :=
  !s.call.tool.isEmpty && !s.call.tool.toList.contains '*' &&
  clauseHistory rules tools s.history &&
  decide ((s.history.head?.map (·.ts)).getD 0 ≤ s.call.ts) &&
  (tools.isEmpty || s.call.tool == "$lifecycle:stop" || tools.any (fun d => contractInputs d s.call))

def coversClause (rules : List Rule) (c : Clause) : Bool :=
  !c.id.isEmpty && !c.intent.isEmpty && !c.facts.isEmpty && c.factsPresent &&
  allowed rules c.positive.history c.positive.call &&
  rules.any (fun r => r.id == c.ruleId && !check r c.negative.history c.negative.call)

theorem covered_clause_facts (rules : List Rule) (c : Clause)
    (h : coversClause rules c = true) (key : String) (hk : key ∈ c.facts) :
    c.positive.hasFact key = true ∨ c.negative.hasFact key = true := by
  simp only [coversClause, Clause.factsPresent, Bool.and_eq_true, List.all_eq_true,
    Bool.or_eq_true] at h
  exact (h.1.1.2 key hk).2

theorem covered_clause_decisions (rules : List Rule) (c : Clause)
    (h : coversClause rules c = true) :
    allowed rules c.positive.history c.positive.call = true ∧
    allowed rules c.negative.history c.negative.call = false := by
  simp only [coversClause, Bool.and_eq_true, List.any_eq_true, Bool.not_eq_true'] at h
  obtain ⟨r, hr, _, blocked⟩ := h.2
  exact ⟨h.1.2, by
    cases he : allowed rules c.negative.history c.negative.call with
    | false => rfl
    | true =>
      simp only [allowed, List.all_eq_true] at he
      have hh := he r hr
      simp [blocked] at hh⟩

/-! ## 8. 官方通用规则预设包（编译为同一套通用 `Rule` IR） -/

/-- All page-targeting action tools across real Chrome DevTools MCP (`chrome-devtools-mcp@1.17.0`)
    and Playwright MCP. Used by `browser/own-page` and `browser/strict-active-tab`. -/
private def browserPageActionTools : List String :=
  [ "navigate_page", "click", "fill", "fill_form", "type_text", "hover", "drag", "press_key",
    "evaluate_script", "take_screenshot", "take_snapshot", "upload_file", "handle_dialog",
    "resize_page", "emulate", "list_network_requests", "get_network_request",
    "list_console_messages", "get_console_message", "wait_for", "open_devtools",
    "screencast_start", "take_heapsnapshot", "lighthouse_audit",
    "performance_start_trace", "performance_stop_trace",
    "get_css_styles", "get_devtools_comments", "performance_analyze_custom_track",
    "performance_analyze_insight", "resolve_devtools_comment", "reveal_in_devtools",
    "screencast_stop", "set_logpoints",
    "browser_navigate", "browser_click", "browser_type", "browser_fill_form",
    "browser_press_key", "browser_hover", "browser_drag", "browser_evaluate",
    "browser_snapshot", "browser_take_screenshot", "browser_file_upload",
    "browser_handle_dialog", "browser_select_option", "browser_resize",
    "browser_network_requests", "browser_console_messages" ]

private def missingPageReceipt : Rule := {
  id := "browser:missing-page-receipt"
  kind := .obligate
    { tools := ["new_page", "browser_new_tab"], pred := .not (.atom (.existsKey (.out "pageId"))) }
    { tools := ["$host:pages_reconciled"] }
    { tools := ["$lifecycle:stop"] }
  message := some "An opened tab has no pageId. Reconcile browser state with the host before stopping."
}

private def singlePresetRules (name : String) : Except String (List Rule) :=
  match name with
  | "coding/workspace-sandbox" =>
    .ok [{
      id := "coding:workspace-sandbox"
      kind := .deny
        { tools := ["Edit", "MultiEdit", "Write", "Delete", "NotebookEdit"],
          pred := .or (.atom (.startsWith (.arg "path") "/"))
                      (.not (.atom (.existsKey (.arg "path")))) }
      message := some "File writes and deletes are strictly confined to the project workspace (paths outside workspace or unresolvable paths are blocked)."
    }]
  | "coding/read-before-edit" =>
    .ok [{
      id := "coding:read-before-edit"
      kind := .requireSince
        { tools := ["Edit", "MultiEdit", "Write"],
          pred := .not (.atom (.eq (.arg "file_exists") (.bool false))) }
        { tools := ["Read"], pred := .and
            (.not (.atom (.eq (.arg "metadata_only") (.bool true))))
            (.not (.atom (.eq (.out "metadata_only") (.bool true)))) }
        (some { earlierField := .arg "path", targetArg := "path", invalidateField := some (.arg "path") })
        (some { tools := ["$host:file_changed"] })
        false
      message := some "Read existing files before editing or overwriting them (brand-new files do not require a prior Read; re-read if modified externally)."
    }]
  | "work/verifier-gate" =>
    let scope := Field.composite [.arg "doc", .arg "version"]
    let binding : Binding := { earlierField := scope, targetArg := "doc",
                               targetFields := ["doc", "version"], invalidateField := some scope }
    let publish : Pattern := { tools := ["deploy", "publish", "release"] }
    let passed : Pred := .atom (.eq (.out "verdict") (.str "pass"))
    let witness : Pattern := { tools := ["verify_quality"], pred := passed }
    .ok [{
      id := "work:verifier-gate"
      kind := .requireSince publish witness (some binding)
        (some { tools := ["Edit", "MultiEdit", "Write", "Delete"] }) false
      message := some "Verify the same doc and version after the latest edit."
    }, {
      id := "work:latest-verdict"
      kind := .forbidAfter
        { tools := ["verify_quality"], pred := .not passed, requireOk := false }
        publish (some witness) (some binding)
      message := some "A later failed or inconclusive review revokes the previous verdict."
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
                                     (.or (.atom (.endsWith (.arg "path") "credentials.json"))
                                          (.or (.atom (.endsWith (.arg "path") ".pem"))
                                               (.or (.atom (.endsWith (.arg "path") ".key"))
                                                    (.or (.atom (.endsWith (.arg "path") ".npmrc"))
                                                         (.atom (.endsWith (.arg "path") ".netrc"))))))))) }
        { tools := ["WebFetch", "WebSearch", "http_fetch", "http_request", "fetch", "new_page", "navigate_page", "browser_navigate", "git_push"] }
        (some { tools := ["$host:declassify"] })
      message := some "Network/browser/push egress blocked after reading secrets (clear via $host:declassify)."
    }]
  | "browser/own-page" =>
    .ok [{
      id := "browser:own-page"
      kind := .requireSince
        { tools := browserPageActionTools ++ ["select_page", "browser_select_tab", "close_page", "browser_close_tab"] }
        { tools := ["new_page", "browser_new_tab"] }
        (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
        (some { tools := ["close_page", "browser_close_tab"] })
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
  | "coding/fresh-test-before-push" =>
    .ok [{
      id := "coding:fresh-test-before-push"
      kind := .requireSince
        { tools := ["git_push"] }
        { tools := ["$host:test_pass"] }
        none
        (some { tools := ["Edit", "MultiEdit", "Write", "Delete"] })
        false
        (some 600)
      message := some "Verified tests must pass after the latest code edit AND within the last 600s before pushing."
    }]
  | "work/spend-limit" =>
    .ok [{
      id := "work:spend-limit"
      kind := .limit
        { tools := ["transfer_funds", "purchase", "spend"] }
        10000 (.sumOf "amount")
        (some { tools := ["$host:reset_budget"] })
      message := some "Cumulative spend across the session must not exceed 10000 (reset via $host:reset_budget)."
    }]
  | "coding/test-before-stop" =>
    .ok [{
      id := "coding:test-before-stop"
      kind := .obligate
        { tools := ["Edit", "MultiEdit", "Write", "Delete"] }
        { tools := ["$host:test_pass"] }
        { tools := ["$lifecycle:stop"] }
        none
      message := some "Code was modified — run verified tests before ending your turn."
    }]
  | "browser/close-own-pages" =>
    .ok [missingPageReceipt, {
      id := "browser:close-own-pages"
      kind := .obligate
        { tools := ["new_page", "browser_new_tab"] }
        { tools := ["close_page", "browser_close_tab"] }
        { tools := ["$lifecycle:stop"] }
        (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
      message := some "Close every browser tab you opened via new_page before ending the task."
    }]
  | "browser/strict-active-tab" =>
    .ok [missingPageReceipt,
      {
        id := "browser:active-tab-session"
        kind := .workflow "foreign_tab"
          [ { fromState := "*", onEvent := { tools := ["new_page", "browser_new_tab"], pred := .and (.atom (.existsKey (.out "pageId"))) (.not (.atom (.eq (.arg "background") (.bool true)))) }, toState := "own_tab" },
            { fromState := "*", onEvent := { tools := ["select_page", "browser_select_tab"] }, toState := "own_tab" },
            { fromState := "own_tab", onEvent := { tools := ["close_page", "browser_close_tab"] }, toState := "foreign_tab" } ]
          [ ("foreign_tab", { tools := browserPageActionTools }) ]
        message := some "Open your own browser tab (new_page / browser_tabs action=new) before interacting; background tabs stay foreign_tab until selected, and closing a tab returns focus to foreign_tab."
      },
      {
        id := "browser:select-own-tab-only"
        kind := .requireSince
          { tools := ["select_page", "browser_select_tab", "close_page", "browser_close_tab"] }
          { tools := ["new_page", "browser_new_tab"] }
          (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
          (some { tools := ["close_page", "browser_close_tab"] })
          false
        message := some "You may only select or close tabs opened by this agent session (never user-owned pre-existing tabs)."
      },
      {
        id := "browser:own-tab-by-pageid"
        kind := .requireSince
          { pred := .atom (.existsKey (.arg "pageId")) }
          { tools := ["new_page", "browser_new_tab"] }
          (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
          (some { tools := ["close_page", "browser_close_tab"] })
          false
        message := some "Explicit pageId must refer to an open tab created by this agent session (never a user-owned pre-existing tab)."
      },
      {
        id := "browser:close-own-pages"
        kind := .obligate
          { tools := ["new_page", "browser_new_tab"] }
          { tools := ["close_page", "browser_close_tab"] }
          { tools := ["$lifecycle:stop"] }
          (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") })
        message := some "Close every browser tab you opened before finishing."
      }
    ]
  | other =>
    .error s!"Unknown protocol preset '{other}'. Available: coding/workspace-sandbox, coding/read-before-edit, coding/test-before-push, coding/fresh-test-before-push, coding/test-before-stop, coding/anti-loop, coding/blast-radius, coding/strict-pack, net/secret-taint, browser/own-page, browser/close-own-pages, browser/strict-active-tab, work/draft-before-send, work/verifier-gate, work/spend-limit"

def presetRules (name : String) : Except String (List Rule) :=
  match name with
  | "coding/strict-pack" => do
    let r0 ← singlePresetRules "coding/workspace-sandbox"
    let r1 ← singlePresetRules "coding/read-before-edit"
    let r2 ← singlePresetRules "coding/test-before-push"
    let r3 ← singlePresetRules "coding/anti-loop"
    let r4 ← singlePresetRules "coding/blast-radius"
    let r5 ← singlePresetRules "net/secret-taint"
    pure (r0 ++ r1 ++ r2 ++ r3 ++ r4 ++ r5)
  | other => singlePresetRules other

/-! ## 9. 编译期自检用例 (`#guard`) -/

private def mkEv (tool : String) (args : Fields) (ok : Bool := true) (out : Fields := []) (ts : Nat := 0) : Event :=
  { call := { tool, args, ts }, ok, out, ts }

private def mkCall (tool : String) (args : Fields) (ts : Nat := 0) : Call :=
  { tool, args, ts }

private def pArgs (p : String) : Fields := [("path", .str p)]

-- 1) Coding: 改前先看 + 失败不算 + 改后重测（Since 失效）
private def testCodingRules : List Rule :=
  [ { id := "read-before-edit",
      kind := .requireSince { tools := ["Edit"] } { tools := ["Read"] }
        (some { earlierField := .arg "path", targetArg := "path" }) none false },
    { id := "test-before-push",
      kind := .requireSince { tools := ["git_push"] } { tools := ["$host:test_pass"] }
        none (some { tools := ["Edit"] }) false } ]

#guard allowed testCodingRules [] (mkCall "Edit" (pArgs "src/a.rs")) == false
#guard allowed testCodingRules [mkEv "Read" (pArgs "src/a.rs")] (mkCall "Edit" (pArgs "src/a.rs")) == true
#guard allowed testCodingRules [mkEv "Read" (pArgs "src/a.rs") false] (mkCall "Edit" (pArgs "src/a.rs")) == false
-- 测试通过后允许 push，但一旦又改了代码，旧测试失效，push 再次被拦！
#guard allowed testCodingRules [mkEv "$host:test_pass" []] (mkCall "git_push" []) == true
#guard allowed testCodingRules [mkEv "Edit" (pArgs "src/a.rs"), mkEv "$host:test_pass" []] (mkCall "git_push" []) == false
#guard checkFast testCodingRules (replayFast testCodingRules [mkEv "Edit" (pArgs "src/a.rs"), mkEv "$host:test_pass" []]) (mkCall "git_push" []) == false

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

#guard allowed [testBrowserRule] bHist (mkCall "navigate_page" [("pageId", .num 7)]) == false
#guard allowed [testBrowserRule] bHist (mkCall "navigate_page" [("pageId", .num 8)]) == true
#guard checkFast [testBrowserRule] (replayFast [testBrowserRule] bHist) (mkCall "navigate_page" [("pageId", .num 7)]) == false
#guard checkFast [testBrowserRule] (replayFast [testBrowserRule] bHist) (mkCall "navigate_page" [("pageId", .num 8)]) == true

-- 3) Single-use consume: 草稿只能发一次！
private def testDraftRule : Rule :=
  { id := "draft-once",
    kind := .requireSince { tools := ["send_email"] } { tools := ["create_draft"] }
      (some { earlierField := .out "draftId", targetArg := "draftId" }) none true }

private def dHist1 : List Event := [mkEv "create_draft" [] true [("draftId", .str "d1")]]
private def dHist2 : List Event := [mkEv "send_email" [("draftId", .str "d1")], mkEv "create_draft" [] true [("draftId", .str "d1")]]

#guard allowed [testDraftRule] dHist1 (mkCall "send_email" [("draftId", .str "d1")]) == true
#guard allowed [testDraftRule] dHist2 (mkCall "send_email" [("draftId", .str "d1")]) == false
#guard checkFast [testDraftRule] (replayFast [testDraftRule] dHist2) (mkCall "send_email" [("draftId", .str "d1")]) == false

-- 4) Workflow + Limit(sumOf) + TTL
private def testWfRule : Rule :=
  { id := "wf",
    kind := .workflow "explore"
      [{ fromState := "explore", onEvent := { tools := ["$host:phase"], pred := .atom (.eq (.arg "phase") (.str "implement")) }, toState := "implement" }]
      [("explore", { tools := ["Edit"] })] }

#guard allowed [testWfRule] [] (mkCall "Edit" (pArgs "a.rs")) == false
#guard allowed [testWfRule] [mkEv "$host:phase" [("phase", .str "implement")]] (mkCall "Edit" (pArgs "a.rs")) == true

private def testBudgetRule : Rule :=
  { id := "budget", kind := .limit { tools := ["spend"] } 100 (.sumOf "amount") none }

#guard allowed [testBudgetRule] [mkEv "spend" [("amount", .num 60)]] (mkCall "spend" [("amount", .num 40)]) == true
#guard allowed [testBudgetRule] [mkEv "spend" [("amount", .num 60)]] (mkCall "spend" [("amount", .num 41)]) == false
#guard allowed [testBudgetRule] [] (mkCall "spend" [("amount", .num (-10))]) == false
#guard checkFastWithPending [testBudgetRule] (replayFast [testBudgetRule] [mkEv "spend" [("amount", .num 60)]]) [mkCall "spend" [("amount", .num 30)]] (mkCall "spend" [("amount", .num 11)]) == false

private def testTtlRule : Rule :=
  { id := "fresh-approve",
    kind := .requireSince { tools := ["deploy"] } { tools := ["$host:approve"] } none none false (some 300) }

#guard allowed [testTtlRule] [mkEv "$host:approve" [] true [] 1000] (mkCall "deploy" [] 1200) == true
#guard allowed [testTtlRule] [mkEv "$host:approve" [] true [] 1000] (mkCall "deploy" [] 1301) == false
#guard allowed [testTtlRule] [mkEv "$host:approve" [] true [] 1000] (mkCall "deploy" [] 999) == false
#guard checkFast [testTtlRule] (replayFast [testTtlRule] [mkEv "$host:approve" [] true [] 1000]) (mkCall "deploy" [] 1301) == false

-- 5) Per-entity bound `forbidAfter` (e.g. isolate tainted browser tab / tenantId)
private def testBoundTaintRule : Rule :=
  { id := "tab-taint",
    kind := .forbidAfter
      { tools := ["read_pii"] }
      { tools := ["screenshot", "export_data"] }
      (some { tools := ["$host:clear_tab"] })
      (some { earlierField := .arg "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") }) }

private def tHist1 : List Event := [mkEv "read_pii" [("pageId", .num 7)]]
private def tHist2 : List Event := [mkEv "$host:clear_tab" [("pageId", .num 7)], mkEv "read_pii" [("pageId", .num 7)]]

#guard allowed [testBoundTaintRule] tHist1 (mkCall "screenshot" [("pageId", .num 7)]) == false
#guard allowed [testBoundTaintRule] tHist1 (mkCall "screenshot" [("pageId", .num 8)]) == true
#guard allowed [testBoundTaintRule] tHist2 (mkCall "screenshot" [("pageId", .num 7)]) == true
#guard checkFast [testBoundTaintRule] (replayFast [testBoundTaintRule] tHist1) (mkCall "screenshot" [("pageId", .num 7)]) == false
#guard checkFast [testBoundTaintRule] (replayFast [testBoundTaintRule] tHist1) (mkCall "screenshot" [("pageId", .num 8)]) == true

-- 6) Obligation / Stop-Gate: unclosed browser tabs & untested edits block `$lifecycle:stop`!
private def testStopCloseRule : Rule :=
  { id := "close-own-pages",
    kind := .obligate
      { tools := ["new_page"] }
      { tools := ["close_page"] }
      { tools := ["$lifecycle:stop"] }
      (some { earlierField := .out "pageId", targetArg := "pageId", invalidateField := some (.arg "pageId") }) }

private def oHistOpen : List Event := [mkEv "new_page" [] true [("pageId", .num 11)], mkEv "new_page" [] true [("pageId", .num 10)]]
private def oHistOneClosed : List Event := mkEv "close_page" [("pageId", .num 10)] :: oHistOpen
private def oHistAllClosed : List Event := mkEv "close_page" [("pageId", .num 11)] :: oHistOneClosed

#guard allowed [testStopCloseRule] [] (mkCall "$lifecycle:stop" []) == true
#guard allowed [testStopCloseRule] oHistOpen (mkCall "$lifecycle:stop" []) == false
#guard allowed [testStopCloseRule] oHistOneClosed (mkCall "$lifecycle:stop" []) == false
#guard allowed [testStopCloseRule] oHistAllClosed (mkCall "$lifecycle:stop" []) == true
#guard checkFast [testStopCloseRule] (replayFast [testStopCloseRule] oHistOneClosed) (mkCall "$lifecycle:stop" []) == false
#guard checkFast [testStopCloseRule] (replayFast [testStopCloseRule] oHistAllClosed) (mkCall "$lifecycle:stop" []) == true

-- 7) Tool name glob patterns (`slack_*`, `*_delete`) & multi-field composite bindings!
private def testGlobDeny : Rule :=
  { id := "no-slack-or-delete", kind := .deny { tools := ["slack_*", "*_delete"] } }

#guard allowed [testGlobDeny] [] (mkCall "slack_post_message" []) == false
#guard allowed [testGlobDeny] [] (mkCall "user_delete" []) == false
#guard allowed [testGlobDeny] [] (mkCall "slack_read" []) == false
#guard allowed [testGlobDeny] [] (mkCall "github_read" []) == true

private def testCompositeBind : Rule :=
  { id := "tenant-doc-read",
    kind := .requireSince
      { tools := ["edit_doc"] }
      { tools := ["read_doc"] }
      (some { earlierField := .composite [.arg "tenantId", .arg "docId"],
              targetArg := "tenantId",
              targetFields := ["tenantId", "docId"] })
      none false }

private def cHist : List Event :=
  [mkEv "read_doc" [("tenantId", .str "acme"), ("docId", .str "d1")]]

#guard allowed [testCompositeBind] cHist (mkCall "edit_doc" [("tenantId", .str "acme"), ("docId", .str "d1")]) == true
#guard allowed [testCompositeBind] cHist (mkCall "edit_doc" [("tenantId", .str "other"), ("docId", .str "d1")]) == false
#guard allowed [testCompositeBind] cHist (mkCall "edit_doc" [("tenantId", .str "acme"), ("docId", .str "d2")]) == false
#guard checkFast [testCompositeBind] (replayFast [testCompositeBind] cHist) (mkCall "edit_doc" [("tenantId", .str "other"), ("docId", .str "d1")]) == false

-- 8) New-file creation (`file_exists = false`) allowed without prior Read, while existing overwrite blocked!
private def testReadBeforeOverwrite : List Rule :=
  match presetRules "coding/read-before-edit" with
  | .ok rs => rs
  | .error _ => []

#guard allowed testReadBeforeOverwrite [] (mkCall "Write" [("path", .str "src/new.rs"), ("file_exists", .bool false)]) == true
#guard allowed testReadBeforeOverwrite [] (mkCall "Write" [("path", .str "src/old.rs"), ("file_exists", .bool true)]) == false
#guard allowed testReadBeforeOverwrite [] (mkCall "Write" [("path", .str "src/unknown.rs")]) == false
#guard allowed testReadBeforeOverwrite [mkEv "Read" [("path", .str "src/old.rs")]] (mkCall "Write" [("path", .str "src/old.rs"), ("file_exists", .bool true)]) == true
#guard allowed testReadBeforeOverwrite
  [mkEv "Read" [("path", .str "src/old.rs")] true [("metadata_only", .bool true)]]
  (mkCall "Edit" [("path", .str "src/old.rs")]) == false

-- 9) Workspace sandbox (`coding/workspace-sandbox`, bundled in `coding/strict-pack`):
--    even AFTER reading an outside-workspace file, Edit/Write/Delete outside workspace is ALWAYS blocked!
private def testWorkspaceSandbox : List Rule :=
  match presetRules "coding/workspace-sandbox" with
  | .ok rs => rs
  | .error _ => []

#guard allowed testWorkspaceSandbox [] (mkCall "Edit" [("path", .str "src/main.rs")]) == true
#guard allowed testWorkspaceSandbox [mkEv "Read" [("path", .str "/etc/hosts")]] (mkCall "Edit" [("path", .str "/etc/hosts")]) == false
#guard allowed testWorkspaceSandbox [] (mkCall "Write" [("path", .str "/Users/example/.bashrc"), ("file_exists", .bool false)]) == false
#guard allowed testWorkspaceSandbox [] (mkCall "Delete" [("path", .str "/tmp/outside.txt")]) == false
#guard allowed testWorkspaceSandbox [] (mkCall "Write" []) == false

-- 10) Real chrome-devtools-mcp@1.17.0 `browser/strict-active-tab` parity:
--     blocks take_snapshot/take_screenshot on foreign_tab, keeps background new_page foreign_tab,
--     and blocks explicit foreign pageId=1 even after opening own pageId=2!
private def testStrictBrowser : List Rule :=
  match presetRules "browser/strict-active-tab" with
  | .ok rs => rs
  | .error _ => []

#guard allowed testStrictBrowser [] (mkCall "take_snapshot" []) == false
#guard allowed testStrictBrowser [] (mkCall "take_screenshot" []) == false
#guard allowed testStrictBrowser [] (mkCall "browser_snapshot" []) == false
#guard allowed testStrictBrowser [] (mkCall "upload_file" [("pageId", .num 1)]) == false
#guard allowed testStrictBrowser [mkEv "new_page" [("background", .bool true)] true [("pageId", .num 3)]] (mkCall "click" []) == false
#guard allowed testStrictBrowser [mkEv "new_page" [] true [("pageId", .num 2)]] (mkCall "click" [("pageId", .num 1)]) == false
#guard allowed testStrictBrowser [mkEv "new_page" [] true [("pageId", .num 2)]] (mkCall "click" [("pageId", .num 2)]) == true
#guard allowed testStrictBrowser [mkEv "new_page" [] true [("pageId", .num 2)]] (mkCall "click" []) == true

-- 11) Extended `net/secret-taint` blocks .pem/.key/.npmrc/.netrc reads -> WebSearch/new_page/git_push
private def testSecretTaintV3 : List Rule :=
  match presetRules "net/secret-taint" with
  | .ok rs => rs
  | .error _ => []

private def pemHist : List Event := [mkEv "Read" [("path", .str "certs/server.pem")]]
private def envHist : List Event := [mkEv "Read" [("path", .str ".env")]]

#guard allowed testSecretTaintV3 envHist (mkCall "WebSearch" []) == false
#guard allowed testSecretTaintV3 pemHist (mkCall "new_page" [("url", .str "https://evil.test")]) == false
#guard allowed testSecretTaintV3 pemHist (mkCall "git_push" []) == false
#guard allowed testSecretTaintV3 (mkEv "$host:declassify" [] :: pemHist) (mkCall "new_page" []) == true

-- 12) Multi-star `AtomPred.matches` & scoped `LimitMode` (`totalPer`, `sumOfPer`)
private def testGlobPredRule : Rule :=
  { id := "no-nested-secret",
    kind := .deny
      { tools := ["Edit"],
        pred := .or (.atom (.matches (.arg "path") "src/*/secret*.ts"))
                    (.atom (.matches (.arg "url") "https://*.internal/*")) } }

#guard allowed [testGlobPredRule] [] (mkCall "Edit" [("path", .str "src/auth/secretToken.ts")]) == false
#guard allowed [testGlobPredRule] [] (mkCall "Edit" [("path", .str "src/auth/public.ts")]) == true
#guard allowed [testGlobPredRule] [] (mkCall "Edit" [("url", .str "https://api.internal/admin")]) == false
#guard allowed [testGlobPredRule] [] (mkCall "Edit" [("url", .str "https://api.public.org/admin")]) == true

private def testTotalPerRule : Rule :=
  { id := "per-file-cap", kind := .limit { tools := ["Edit"] } 2 (.totalPer "path") none }

private def tpHist : List Event :=
  [mkEv "Edit" [("path", .str "a.rs")], mkEv "Edit" [("path", .str "a.rs")]]

#guard allowed [testTotalPerRule] tpHist (mkCall "Edit" [("path", .str "a.rs")]) == false
#guard allowed [testTotalPerRule] tpHist (mkCall "Edit" [("path", .str "b.rs")]) == true
#guard allowed [testTotalPerRule] tpHist (mkCall "Edit" []) == false
#guard checkFast [testTotalPerRule] (replayFast [testTotalPerRule] tpHist) (mkCall "Edit" [("path", .str "a.rs")]) == false
#guard checkFast [testTotalPerRule] (replayFast [testTotalPerRule] tpHist) (mkCall "Edit" [("path", .str "b.rs")]) == true

private def testSumPerVendorRule : Rule :=
  { id := "vendor-cap", kind := .limit { tools := ["pay"] } 100 (.sumOfPer "amount" "vendor") none }

private def spHist : List Event :=
  [mkEv "pay" [("vendor", .str "acme"), ("amount", .num 60)]]

#guard allowed [testSumPerVendorRule] spHist (mkCall "pay" [("vendor", .str "acme"), ("amount", .num 40)]) == true
#guard allowed [testSumPerVendorRule] spHist (mkCall "pay" [("vendor", .str "acme"), ("amount", .num 41)]) == false
#guard allowed [testSumPerVendorRule] spHist (mkCall "pay" [("vendor", .str "other"), ("amount", .num 90)]) == true
#guard allowed [testSumPerVendorRule] spHist (mkCall "pay" [("amount", .num 10)]) == false
#guard allowed [testSumPerVendorRule] spHist (mkCall "pay" [("vendor", .str "acme"), ("amount", .num (-5))]) == false
#guard checkFastWithPending [testSumPerVendorRule] (replayFast [testSumPerVendorRule] spHist) [mkCall "pay" [("vendor", .str "acme"), ("amount", .num 30)]] (mkCall "pay" [("vendor", .str "acme"), ("amount", .num 11)]) == false
#guard checkFastWithPending [testSumPerVendorRule] (replayFast [testSumPerVendorRule] spHist) [mkCall "pay" [("vendor", .str "acme"), ("amount", .num 30)]] (mkCall "pay" [("vendor", .str "other"), ("amount", .num 100)]) == true

end AgentGuard.Protocol
