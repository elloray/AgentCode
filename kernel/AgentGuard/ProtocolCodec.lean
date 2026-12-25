import AgentGuard.MiniJson
import AgentGuard.Protocol

/-!
# 通用规则内核 JSON 编解码协议 (`ProtocolCodec.lean`)

支持以下无状态和增量内核命令：
1. `protocolAudit`     : 展开预设 + 静态审计规则集（检测重名、死锁、零上限、不可达工作流状态等）
2. `protocolInitFast`  : 初始化 O(1) `FastState` 摘要
3. `protocolEvalFast`  : O(1) 快速检查（由 `checkFast_eq_allowed` 证明与全量日志规范 100% 等价）
4. `protocolCommitFast`: O(1) 提交单条已执行事件并更新 `FastState` + 抗压缩状态摘要
5. `protocolCheck`     : 基于完整按时间顺序（oldest-first）历史日志的无状态重放校验（用于离线审计）
6. `protocolPresets`   : 列出内置标准协议预设包
7. `protocolContract`  : 检查工具调用及其成功条件
8. `protocolPageOpen`  : 检查开页回执与原有及退役页签的一致性

所有解析错误均返回 `ok: false`（fail-closed）。
-/

namespace AgentGuard.Protocol

/-! ## 基础值与事件编解码 -/

def valToJson : Val → Json
  | .str s => .str s
  | .num n => .num n
  | .bool b => .bool b

def parseVal : Json → Except String Val
  | .str s => .ok (.str s)
  | .num n => .ok (.num n)
  | .bool b => .ok (.bool b)
  | _ => .error "protocol value must be a JSON string, integer, or boolean"

def fieldsToJson (fs : Fields) : Json :=
  Json.mkObj (fs.map fun (k, v) => (k, valToJson v))

def parseFields : Json → Except String Fields
  | .obj kvs => kvs.mapM fun (k, v) => do
      let v' ← parseVal v
      pure (k, v')
  | .null => .ok []
  | _ => .error "expected a JSON object of scalar fields"

def optFields (j : Json) (key : String) : Except String Fields :=
  match j.getObjVal? key with
  | .ok v => parseFields v
  | .error _ => .ok []

def parseOptStrP (j : Json) (key : String) : Except String (Option String) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => some <$> v.getStr?

def parseOptBoolP (j : Json) (key : String) : Except String (Option Bool) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => some <$> v.getBool?

def parseStrListOptP (j : Json) (key : String) : Except String (List String) :=
  match j.getObjVal? key with
  | .error _ => .ok []
  | .ok Json.null => .ok []
  | .ok v => do
    let arr ← v.getArr?
    arr.toList.mapM Json.getStr?

def parseOptNatP (j : Json) (key : String) : Except String (Option Nat) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => some <$> v.getNat?

def parseCall (j : Json) : Except String Call := do
  let tool ← (← j.getObjVal? "tool").getStr?
  let args ← optFields j "args"
  let ts := (← parseOptNatP j "ts").getD 0
  pure { tool, args, ts }

def parseEvent (j : Json) : Except String Event := do
  let call ← parseCall (← j.getObjVal? "call")
  let ok ← (← j.getObjVal? "ok").getBool?
  let out ← optFields j "out"
  let ts := (← parseOptNatP j "ts").getD call.ts
  pure { call, ok, out, ts }

/-! ## Field / AtomPred / Pred / Pattern 编解码 -/

def atomicFieldToJson : AtomicField → Json
  | .arg k => Json.mkObj [("from", .str "arg"), ("key", .str k)]
  | .out k => Json.mkObj [("from", .str "out"), ("key", .str k)]

def parseAtomicField (j : Json) : Except String AtomicField := do
  let src ← (← j.getObjVal? "from").getStr?
  let key ← (← j.getObjVal? "key").getStr?
  match src with
  | "arg" => pure (.arg key)
  | "out" => pure (.out key)
  | other => throw s!"unknown atomic field source '{other}' (expected 'arg' or 'out')"

def fieldToJson : Field → Json
  | .arg k => Json.mkObj [("from", .str "arg"), ("key", .str k)]
  | .out k => Json.mkObj [("from", .str "out"), ("key", .str k)]
  | .composite fs => Json.mkObj [("from", .str "composite"), ("fields", .arr (fs.map atomicFieldToJson).toArray)]

def parseField (j : Json) : Except String Field := do
  let src ← (← j.getObjVal? "from").getStr?
  match src with
  | "arg" => .arg <$> (← j.getObjVal? "key").getStr?
  | "out" => .out <$> (← j.getObjVal? "key").getStr?
  | "composite" => do
    let arr ← (← j.getObjVal? "fields").getArr?
    .composite <$> arr.toList.mapM parseAtomicField
  | other => throw s!"unknown field source '{other}' (expected 'arg', 'out', or 'composite')"

def atomPredToJson : AtomPred → Json
  | .eq f v => Json.mkObj [("op", .str "eq"), ("field", fieldToJson f), ("val", valToJson v)]
  | .ne f v => Json.mkObj [("op", .str "ne"), ("field", fieldToJson f), ("val", valToJson v)]
  | .startsWith f pre => Json.mkObj [("op", .str "startsWith"), ("field", fieldToJson f), ("val", .str pre)]
  | .endsWith f suf => Json.mkObj [("op", .str "endsWith"), ("field", fieldToJson f), ("val", .str suf)]
  | .contains f sub => Json.mkObj [("op", .str "contains"), ("field", fieldToJson f), ("val", .str sub)]
  | .matches f pat => Json.mkObj [("op", .str "matches"), ("field", fieldToJson f), ("val", .str pat)]
  | .inList f vals => Json.mkObj [("op", .str "inList"), ("field", fieldToJson f), ("vals", .arr (vals.map valToJson).toArray)]
  | .gt f n => Json.mkObj [("op", .str "gt"), ("field", fieldToJson f), ("val", .num n)]
  | .ge f n => Json.mkObj [("op", .str "ge"), ("field", fieldToJson f), ("val", .num n)]
  | .lt f n => Json.mkObj [("op", .str "lt"), ("field", fieldToJson f), ("val", .num n)]
  | .le f n => Json.mkObj [("op", .str "le"), ("field", fieldToJson f), ("val", .num n)]
  | .existsKey f => Json.mkObj [("op", .str "exists"), ("field", fieldToJson f)]
  | .distinct fs => Json.mkObj [("op", .str "distinct"), ("field", fieldToJson (.composite fs))]

def parseAtomPred (j : Json) : Except String AtomPred := do
  let op ← (← j.getObjVal? "op").getStr?
  let f ← parseField (← j.getObjVal? "field")
  match op with
  | "eq" => .eq f <$> parseVal (← j.getObjVal? "val")
  | "ne" => .ne f <$> parseVal (← j.getObjVal? "val")
  | "startsWith" => .startsWith f <$> (← j.getObjVal? "val").getStr?
  | "endsWith" => .endsWith f <$> (← j.getObjVal? "val").getStr?
  | "contains" => .contains f <$> (← j.getObjVal? "val").getStr?
  | "matches" => .matches f <$> (← j.getObjVal? "val").getStr?
  | "inList" => do
    let arr ← (← j.getObjVal? "vals").getArr?
    let vs ← arr.toList.mapM parseVal
    pure (.inList f vs)
  | "gt" => .gt f <$> (← j.getObjVal? "val").getInt?
  | "ge" => .ge f <$> (← j.getObjVal? "val").getInt?
  | "lt" => .lt f <$> (← j.getObjVal? "val").getInt?
  | "le" => .le f <$> (← j.getObjVal? "val").getInt?
  | "exists" => pure (.existsKey f)
  | "distinct" =>
    match f with
    | .composite (a :: b :: rest) => pure (.distinct (a :: b :: rest))
    | _ => throw "distinct requires at least two fields"
  | other => throw s!"unknown predicate op '{other}'"

partial def predToJson : Pred → Json
  | .tt => Json.mkObj [("kind", .str "tt")]
  | .atom a => Json.mkObj [("kind", .str "atom"), ("atom", atomPredToJson a)]
  | .and a b => Json.mkObj [("kind", .str "and"), ("a", predToJson a), ("b", predToJson b)]
  | .or a b => Json.mkObj [("kind", .str "or"), ("a", predToJson a), ("b", predToJson b)]
  | .not a => Json.mkObj [("kind", .str "not"), ("a", predToJson a)]

partial def parsePred (j : Json) : Except String Pred := do
  match j with
  | Json.null => pure .tt
  | _ =>
    let kind ← (← j.getObjVal? "kind").getStr?
    match kind with
    | "tt" => pure .tt
    | "atom" => .atom <$> parseAtomPred (← j.getObjVal? "atom")
    | "and" => do
      let a ← parsePred (← j.getObjVal? "a")
      let b ← parsePred (← j.getObjVal? "b")
      pure (.and a b)
    | "or" => do
      let a ← parsePred (← j.getObjVal? "a")
      let b ← parsePred (← j.getObjVal? "b")
      pure (.or a b)
    | "not" => .not <$> parsePred (← j.getObjVal? "a")
    | other => throw s!"unknown pred kind '{other}'"

def patternToJson (p : Pattern) : Json :=
  Json.mkObj [
    ("tools", .arr (p.tools.map Json.str).toArray),
    ("pred", predToJson p.pred),
    ("requireOk", .bool p.requireOk)
  ]

def parsePattern (j : Json) : Except String Pattern := do
  let tools ← parseStrListOptP j "tools"
  let pred ← match j.getObjVal? "pred" with
    | .error _ => pure .tt
    | .ok pv => parsePred pv
  let requireOk := (← parseOptBoolP j "requireOk").getD true
  pure { tools, pred, requireOk }

def parseOptPattern (j : Json) (key : String) : Except String (Option Pattern) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => some <$> parsePattern v

/-! ## Binding / RuleKind / Rule 编解码 -/

def bindingToJson (b : Binding) : Json :=
  let base := [
    ("earlierField", fieldToJson b.earlierField),
    ("targetArg", .str b.targetArg),
    ("invalidateField", match b.invalidateField with | some f => fieldToJson f | none => .null)
  ]
  if b.targetFields.isEmpty then Json.mkObj base
  else Json.mkObj (base ++ [("targetFields", .arr (b.targetFields.map Json.str).toArray)])

def parseBinding (j : Json) : Except String Binding := do
  let earlierField ← parseField (← j.getObjVal? "earlierField")
  let targetArg ← (← j.getObjVal? "targetArg").getStr?
  let invalidateField ← match j.getObjVal? "invalidateField" with
    | .error _ => pure none
    | .ok Json.null => pure none
    | .ok v => some <$> parseField v
  let targetFields ← parseStrListOptP j "targetFields"
  pure { earlierField, targetArg, invalidateField, targetFields }

def parseOptBinding (j : Json) (key : String) : Except String (Option Binding) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => some <$> parseBinding v

def limitModeToJson : LimitMode → Json
  | .total => Json.mkObj [("mode", .str "total")]
  | .totalPer sk => Json.mkObj [("mode", .str "totalPer"), ("scopeKey", .str sk)]
  | .distinctBy k => Json.mkObj [("mode", .str "distinctBy"), ("argKey", .str k)]
  | .consecutiveSame k => Json.mkObj [("mode", .str "consecutiveSame"), ("argKey", .str k)]
  | .sumOf k => Json.mkObj [("mode", .str "sumOf"), ("argKey", .str k)]
  | .sumOfPer ak sk => Json.mkObj [("mode", .str "sumOfPer"), ("argKey", .str ak), ("scopeKey", .str sk)]

def parseLimitMode (j : Json) : Except String LimitMode := do
  let m ← (← j.getObjVal? "mode").getStr?
  match m with
  | "total" => pure .total
  | "totalPer" => .totalPer <$> (← j.getObjVal? "scopeKey").getStr?
  | "distinctBy" => .distinctBy <$> (← j.getObjVal? "argKey").getStr?
  | "consecutiveSame" => .consecutiveSame <$> (← j.getObjVal? "argKey").getStr?
  | "sumOf" => .sumOf <$> (← j.getObjVal? "argKey").getStr?
  | "sumOfPer" => do
    let ak ← (← j.getObjVal? "argKey").getStr?
    let sk ← (← j.getObjVal? "scopeKey").getStr?
    pure (.sumOfPer ak sk)
  | other => throw s!"unknown limit mode '{other}'"

def wfTransitionToJson (t : WorkflowTransition) : Json :=
  Json.mkObj [
    ("fromState", .str t.fromState),
    ("onEvent", patternToJson t.onEvent),
    ("toState", .str t.toState)
  ]

def parseWfTransition (j : Json) : Except String WorkflowTransition := do
  let fromState ← (← j.getObjVal? "fromState").getStr?
  let onEvent ← parsePattern (← j.getObjVal? "onEvent")
  let toState ← (← j.getObjVal? "toState").getStr?
  pure { fromState, onEvent, toState }

def ruleToJson (r : Rule) : Json :=
  let msgJson := match r.message with | some m => .str m | none => .null
  match r.kind with
  | .requireSince target need bindOpt invOpt consumeOnce ttlOpt =>
    Json.mkObj [
      ("id", .str r.id),
      ("kind", .str "requireSince"),
      ("message", msgJson),
      ("target", patternToJson target),
      ("need", patternToJson need),
      ("bind", match bindOpt with | some b => bindingToJson b | none => .null),
      ("invalidatedBy", match invOpt with | some i => patternToJson i | none => .null),
      ("consumeOnce", .bool consumeOnce),
      ("validForSecs", match ttlOpt with | some s => .num (Int.ofNat s) | none => .null)
    ]
  | .forbidAfter trigger forbidden clearedBy bindOpt =>
    Json.mkObj [
      ("id", .str r.id),
      ("kind", .str "forbidAfter"),
      ("message", msgJson),
      ("trigger", patternToJson trigger),
      ("forbidden", patternToJson forbidden),
      ("clearedBy", match clearedBy with | some cl => patternToJson cl | none => .null),
      ("bind", match bindOpt with | some b => bindingToJson b | none => .null)
    ]
  | .workflow initial transitions forbidInState =>
    let forbids := forbidInState.map fun (st, pat) =>
      Json.mkObj [("state", .str st), ("pattern", patternToJson pat)]
    Json.mkObj [
      ("id", .str r.id),
      ("kind", .str "workflow"),
      ("message", msgJson),
      ("initial", .str initial),
      ("transitions", .arr (transitions.map wfTransitionToJson).toArray),
      ("forbidInState", .arr forbids.toArray)
    ]
  | .limit target maxCount mode resetBy =>
    Json.mkObj [
      ("id", .str r.id),
      ("kind", .str "limit"),
      ("message", msgJson),
      ("target", patternToJson target),
      ("maxCount", .num (Int.ofNat maxCount)),
      ("limitMode", limitModeToJson mode),
      ("resetBy", match resetBy with | some rb => patternToJson rb | none => .null)
    ]
  | .deny target =>
    Json.mkObj [
      ("id", .str r.id),
      ("kind", .str "deny"),
      ("message", msgJson),
      ("target", patternToJson target)
    ]
  | .obligate trigger fulfill gate bindOpt =>
    Json.mkObj [
      ("id", .str r.id),
      ("kind", .str "obligate"),
      ("message", msgJson),
      ("trigger", patternToJson trigger),
      ("fulfill", patternToJson fulfill),
      ("gate", patternToJson gate),
      ("bind", match bindOpt with | some b => bindingToJson b | none => .null)
    ]

def parseRule (j : Json) : Except String Rule := do
  let id ← (← j.getObjVal? "id").getStr?
  let message ← parseOptStrP j "message"
  let kindStr ← (← j.getObjVal? "kind").getStr?
  match kindStr with
  | "requireSince" =>
    let target ← parsePattern (← j.getObjVal? "target")
    let need ← parsePattern (← j.getObjVal? "need")
    let bindOpt ← parseOptBinding j "bind"
    let invOpt ← parseOptPattern j "invalidatedBy"
    let consumeOnce := (← parseOptBoolP j "consumeOnce").getD false
    let ttlOpt ← parseOptNatP j "validForSecs"
    pure { id, kind := .requireSince target need bindOpt invOpt consumeOnce ttlOpt, message }
  | "forbidAfter" =>
    let trigger ← parsePattern (← j.getObjVal? "trigger")
    let forbidden ← parsePattern (← j.getObjVal? "forbidden")
    let clearedBy ← parseOptPattern j "clearedBy"
    let bindOpt ← parseOptBinding j "bind"
    pure { id, kind := .forbidAfter trigger forbidden clearedBy bindOpt, message }
  | "workflow" =>
    let initial ← (← j.getObjVal? "initial").getStr?
    let trArr ← (← j.getObjVal? "transitions").getArr?
    let transitions ← trArr.toList.mapM parseWfTransition
    let fbArr ← (← j.getObjVal? "forbidInState").getArr?
    let forbidInState ← fbArr.toList.mapM fun item => do
      let st ← (← item.getObjVal? "state").getStr?
      let pat ← parsePattern (← item.getObjVal? "pattern")
      pure (st, pat)
    pure { id, kind := .workflow initial transitions forbidInState, message }
  | "limit" =>
    let target ← parsePattern (← j.getObjVal? "target")
    let maxCount ← (← j.getObjVal? "maxCount").getNat?
    let mode ← parseLimitMode (← j.getObjVal? "limitMode")
    let resetBy ← parseOptPattern j "resetBy"
    pure { id, kind := .limit target maxCount mode resetBy, message }
  | "deny" =>
    let target ← parsePattern (← j.getObjVal? "target")
    pure { id, kind := .deny target, message }
  | "obligate" =>
    let trigger ← parsePattern (← j.getObjVal? "trigger")
    let fulfill ← parsePattern (← j.getObjVal? "fulfill")
    let gate ← parsePattern (← j.getObjVal? "gate")
    let bindOpt ← parseOptBinding j "bind"
    pure { id, kind := .obligate trigger fulfill gate bindOpt, message }
  | other => throw s!"unknown protocol rule kind '{other}'"

/-- 展开 `presets` + `rules`（先预设后自定义，保持确定顺序）。 -/
private def parseMeta (j : Json) : Except String MetaRule := do
  let id ← (← j.getObjVal? "id").getStr?
  let kind ← (← j.getObjVal? "requiresKind").getStr?
  let forEffect ← (← j.getObjVal? "forEffect").getStr?
  let targets ← parseStrListOptP j "targets"
  let evidence ← parseStrListOptP j "evidence"
  let binding ← parseOptBinding j "bind"
  let consumeOnce := (← parseOptBoolP j "consumeOnce").getD false
  let maxAge ← parseOptNatP j "maxAge"
  let ceiling ← parseOptNatP j "ceiling"
  let evidencePred ← match j.getObjVal? "evidencePred" with
    | .error _ | .ok .null => pure none
    | .ok p => some <$> parsePred p
  let allowedClears ← parseStrListOptP j "allowedClears"
  let inState ← parseOptStrP j "inState"
  let witness ← match j.getObjVal? "witness" with
    | .error _ | .ok .null => pure none
    | .ok v => do some <$> (← v.getArr?).toList.mapM parseEvent
  pure { id, kind, forEffect, targets, evidence, binding, consumeOnce, maxAge, ceiling,
         evidencePred, allowedClears, inState, witness }

private def parseTypes (j : Json) (key : String) : Except String (List (String × String)) :=
  match j.getObjVal? key with
  | .error _ => .ok []
  | .ok (.obj kvs) => kvs.mapM fun (k, v) => do pure (k, ← v.getStr?)
  | _ => .error s!"Invalid type declaration '{key}'"

private def parseToolDeclaration (j : Json) : Except String ToolDeclaration := do
  let name ← (← j.getObjVal? "name").getStr?
  let version ← (← j.getObjVal? "version").getStr?
  let effect ← (← j.getObjVal? "effect").getStr?
  let success ← (← j.getObjVal? "success").getStr?
  let inputs ← parseStrListOptP j "inputs"
  let outputs ← parseStrListOptP j "outputs"
  let inputTypes ← parseTypes j "input_types"
  let outputTypes ← parseTypes j "output_types"
  let successWhen ← match j.getObjVal? "success_when" with
    | .error _ | .ok .null => pure Pred.tt
    | .ok v => parsePred v
  pure { name, version, effect, inputs, outputs, success, inputTypes, outputTypes, successWhen }

private def parsePages (v : Json) : Except String (List Nat) := do
  (← v.getArr?).toList.mapM fun n => n.getNat?

def handleProtocolPageOpen (req : Json) : Json :=
  let result : Except String Bool := do
    let initialized ← (← req.getObjVal? "initialized").getBool?
    let stable ← (← req.getObjVal? "stableDelta").getBool?
    let live ← parsePages (← req.getObjVal? "live")
    let retired ← parsePages (← req.getObjVal? "retired")
    let listed ← match ← req.getObjVal? "listed" with
      | .null => pure none
      | ids => some <$> parsePages ids
    let claimed ← parseOptNatP req "claimed"
    let page ← (← req.getObjVal? "page").getNat?
    return pageOpenValid initialized stable live retired listed claimed page
  match result with
  | .ok valid => Json.mkObj [("ok", .bool true), ("valid", .bool valid)]
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]

def handleProtocolContract (req : Json) : Json :=
  let result : Except String Bool := do
    let d ← parseToolDeclaration (← req.getObjVal? "declaration")
    if !validDeclaration d then throw "invalid contract"
    match req.getObjVal? "event" with
    | .ok v => return contractSuccess d (← parseEvent v)
    | .error _ => return contractInputs d (← parseCall (← req.getObjVal? "call"))
  match result with
  | .ok valid => Json.mkObj [("ok", .bool true), ("valid", .bool valid)]
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]

private def parseClauseCase (j : Json) : Except String ClauseCase := do
  let call ← parseCall (← j.getObjVal? "call")
  let events ← (← j.getObjVal? "history").getArr?
  let history ← events.toList.mapM parseEvent
  pure { call, history := history.reverse }

private def parseClause (j : Json) : Except String Clause := do
  let id ← (← j.getObjVal? "id").getStr?
  let intent ← (← j.getObjVal? "intent").getStr?
  let facts ← parseStrListOptP j "facts"
  let ruleId ← (← j.getObjVal? "ruleId").getStr?
  let positive ← parseClauseCase (← j.getObjVal? "positive")
  let negative ← parseClauseCase (← j.getObjVal? "negative")
  pure { id, intent, facts, ruleId, positive, negative }

private def parseRuleSet (j : Json) : Except String (List Rule × String) := do
  let presetNames ← parseStrListOptP j "presets"
  let expandedPresets ← presetNames.mapM presetRules
  let mut custom := []
  let mut inventory := []
  let mut metas := []
  let mut clauses := []
  let arr ← match j.getObjVal? "rules" with
    | .error _ | .ok .null => pure #[]
    | .ok v => v.getArr?
  for item in arr do
    let kind ← (← item.getObjVal? "kind").getStr?
    if kind == "tool" then
      inventory := (← parseToolDeclaration item) :: inventory
    else if kind == "meta" then
      metas := (← parseMeta item) :: metas
    else if kind == "clause" then
      clauses := (← parseClause item) :: clauses
    else
      custom := (← parseRule item) :: custom
  -- Preserve the policy author's ordering for replay and state slices.
  let rules := expandedPresets.flatten ++ custom.reverse
  if rules.isEmpty then throw "Empty policies are not executable."
  let mut seen := rules.map (·.id)
  if seen.eraseDups.length != seen.length then throw "Duplicate rule ID after preset expansion."
  validateMeta rules metas.reverse inventory.reverse
  for r in custom do
    if !ruleDeclared inventory r then
      throw s!"Rule '{r.id}' references an undeclared tool, invalid gate, unavailable field or incompatible type. Check inputs, outputs and bindings."
  let progress ← progressCheck rules inventory.reverse
  seen := seen ++ metas.map (·.id)
  for c in clauses.reverse do
    if seen.contains c.id then throw s!"Duplicate clause ID '{c.id}'."
    seen := c.id :: seen
    if !c.factsPresent then throw s!"Clause '{c.id}' declares facts absent from both examples."
    if !c.positive.executable rules inventory || !c.negative.executable rules inventory then
      throw s!"Clause '{c.id}' has a blocked history, invalid timing or inconsistent contract fields."
    if !coversClause rules c then
      throw s!"Clause '{c.id}' failed. Expected a permitted positive example and a negative blocked by '{c.ruleId}'."
  pure (rules, progress)

def parseRulesAndPresets (j : Json) : Except String (List Rule) := do
  return (← parseRuleSet j).1

/-! ## O(1) `RuleState` / `FastState` 无损序列化 -/

def ruleStateTag : RuleState → String
  | .stateless => "stateless"
  | .flag _ => "flag"
  | .count _ => "count"
  | .valSet _ => "valSet"
  | .valBag _ => "valBag"
  | .wf _ => "wf"
  | .streak _ _ => "streak"
  | .optTs _ => "optTs"
  | .tsBag _ => "tsBag"
  | .valTsMap _ => "valTsMap"
  | .valTsBag _ => "valTsBag"
  | .valCountMap _ => "valCountMap"

def ruleStateToJson : RuleState → Json
  | .stateless => Json.mkObj [("kind", .str "stateless")]
  | .flag b => Json.mkObj [("kind", .str "flag"), ("active", .bool b)]
  | .count n => Json.mkObj [("kind", .str "count"), ("n", .num (Int.ofNat n))]
  | .valSet xs => Json.mkObj [("kind", .str "valSet"), ("vals", .arr (xs.map valToJson).toArray)]
  | .valBag xs => Json.mkObj [("kind", .str "valBag"), ("vals", .arr (xs.map valToJson).toArray)]
  | .wf s => Json.mkObj [("kind", .str "wf"), ("current", .str s)]
  | .streak lp n =>
    Json.mkObj [
      ("kind", .str "streak"),
      ("last", match lp with | some v => valToJson v | none => .null),
      ("n", .num (Int.ofNat n))
    ]
  | .optTs o =>
    Json.mkObj [
      ("kind", .str "optTs"),
      ("ts", match o with | some t => .num (Int.ofNat t) | none => .null)
    ]
  | .tsBag xs =>
    Json.mkObj [("kind", .str "tsBag"), ("tsList", .arr (xs.map (fun t => .num (Int.ofNat t))).toArray)]
  | .valTsMap xs =>
    Json.mkObj [
      ("kind", .str "valTsMap"),
      ("entries", .arr (xs.map fun (v, t) => Json.mkObj [("val", valToJson v), ("ts", .num (Int.ofNat t))]).toArray)
    ]
  | .valTsBag xs =>
    Json.mkObj [
      ("kind", .str "valTsBag"),
      ("entries", .arr (xs.map fun (v, t) => Json.mkObj [("val", valToJson v), ("ts", .num (Int.ofNat t))]).toArray)
    ]
  | .valCountMap xs =>
    Json.mkObj [
      ("kind", .str "valCountMap"),
      ("entries", .arr (xs.map fun (v, n) => Json.mkObj [("val", valToJson v), ("n", .num (Int.ofNat n))]).toArray)
    ]

private def parseValCountEntry (j : Json) : Except String (Val × Nat) := do
  let v ← parseVal (← j.getObjVal? "val")
  let n ← (← j.getObjVal? "n").getNat?
  pure (v, n)

private def parseValTsEntry (j : Json) : Except String (Val × Nat) := do
  let v ← parseVal (← j.getObjVal? "val")
  let t ← (← j.getObjVal? "ts").getNat?
  pure (v, t)

def parseRuleState (j : Json) : Except String RuleState := do
  let k ← (← j.getObjVal? "kind").getStr?
  match k with
  | "stateless" => pure .stateless
  | "flag" => .flag <$> (← j.getObjVal? "active").getBool?
  | "count" => .count <$> (← j.getObjVal? "n").getNat?
  | "valSet" => do
    let arr ← (← j.getObjVal? "vals").getArr?
    .valSet <$> arr.toList.mapM parseVal
  | "valBag" => do
    let arr ← (← j.getObjVal? "vals").getArr?
    .valBag <$> arr.toList.mapM parseVal
  | "wf" => .wf <$> (← j.getObjVal? "current").getStr?
  | "streak" => do
    let last ← match j.getObjVal? "last" with
      | .error _ => pure none
      | .ok Json.null => pure none
      | .ok v => some <$> parseVal v
    let n ← (← j.getObjVal? "n").getNat?
    pure (.streak last n)
  | "optTs" => .optTs <$> parseOptNatP j "ts"
  | "tsBag" => do
    let arr ← (← j.getObjVal? "tsList").getArr?
    .tsBag <$> arr.toList.mapM Json.getNat?
  | "valTsMap" => do
    let arr ← (← j.getObjVal? "entries").getArr?
    .valTsMap <$> arr.toList.mapM parseValTsEntry
  | "valTsBag" => do
    let arr ← (← j.getObjVal? "entries").getArr?
    .valTsBag <$> arr.toList.mapM parseValTsEntry
  | "valCountMap" => do
    let arr ← (← j.getObjVal? "entries").getArr?
    .valCountMap <$> arr.toList.mapM parseValCountEntry
  | other => throw s!"unknown RuleState kind '{other}'"

def fastStateToJson (sts : FastState) : Json :=
  .arr (sts.map ruleStateToJson).toArray

private def validateFastState : List Rule → List RuleState → Except String Unit
  | [], [] => .ok ()
  | r :: rs, st :: sts =>
    if ruleStateTag st != ruleStateTag (initRuleState r) then
      .error s!"fastState slice mismatch for rule '{r.id}': expected '{ruleStateTag (initRuleState r)}', got '{ruleStateTag st}'"
    else
      validateFastState rs sts
  | _, _ => .error "fastState length does not match rules length (fail-closed)"

def parseFastStateFor (rules : List Rule) (j : Json) : Except String FastState := do
  let arr ← j.getArr?
  let sts ← arr.toList.mapM parseRuleState
  validateFastState rules sts
  pure sts

def auditFindingToJson (f : AuditFinding) : Json :=
  Json.mkObj [
    ("severity", .str f.severity),
    ("code", .str f.code),
    ("ruleId", .str f.ruleId),
    ("message", .str f.message)
  ]

/-! ## 命令处理器 -/

def handleProtocolAudit (req : Json) : Json :=
  match parseRuleSet req with
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]
  | .ok (rules, progress) =>
    let findings := auditRules rules
    let hasErr := findings.any (fun f => f.severity == "error")
    Json.mkObj [
      ("ok", .bool (!hasErr)),
      ("cmd", .str "protocolAudit"),
      ("progress", .str progress),
      ("rules", .arr (rules.map ruleToJson).toArray),
      ("findings", .arr (findings.map auditFindingToJson).toArray)
    ]

def handleProtocolInitFast (req : Json) : Json :=
  match parseRulesAndPresets req with
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]
  | .ok rules =>
    let findings := auditRules rules
    let hasErr := findings.any (fun f => f.severity == "error")
    if hasErr then
      Json.mkObj [
        ("ok", .bool false),
        ("cmd", .str "protocolInitFast"),
        ("error", .str "Protocol rules failed Lean static audit (fail-closed)."),
        ("findings", .arr (findings.map auditFindingToJson).toArray)
      ]
    else
      let sts := initFast rules
      Json.mkObj [
        ("ok", .bool true),
        ("cmd", .str "protocolInitFast"),
        ("rules", .arr (rules.map ruleToJson).toArray),
        ("findings", .arr (findings.map auditFindingToJson).toArray),
        ("fastState", fastStateToJson sts),
        ("stateSummary", .arr ((summarizeFastState rules sts).map Json.str).toArray)
      ]

def handleProtocolEvalFast (req : Json) : Json :=
  let parsed : Except String (List Rule × FastState × List Call × Call) := do
    let rules ← parseRulesAndPresets req
    let sts ← parseFastStateFor rules (← req.getObjVal? "fastState")
    let pending ← match req.getObjVal? "pendingCalls" with
      | .error _ | .ok Json.null => pure []
      | .ok v => do
        let arr ← v.getArr?
        arr.toList.mapM parseCall
    let call ← parseCall (← req.getObjVal? "call")
    pure (rules, sts, pending, call)
  match parsed with
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]
  | .ok (rules, sts, pending, call) =>
    let allow := checkFastWithPending rules sts pending call
    let vs := (explainFastWithPending rules sts pending call).map fun (id, h) =>
      Json.mkObj [("id", .str id), ("hint", .str h)]
    let thm := if pending.isEmpty then "checkFast_eq_allowed" else "reserve_limitTotal_blocks_when_saturated"
    Json.mkObj [
      ("ok", .bool true),
      ("cmd", .str "protocolEvalFast"),
      ("allow", .bool allow),
      ("theorem", .str thm),
      ("violations", .arr vs.toArray),
      ("stateSummary", .arr ((summarizeFastState rules sts).map Json.str).toArray)
    ]

def handleProtocolCommitFast (req : Json) : Json :=
  let parsed : Except String (List Rule × FastState × Event) := do
    let rules ← parseRulesAndPresets req
    let sts ← parseFastStateFor rules (← req.getObjVal? "fastState")
    let ev ← parseEvent (← req.getObjVal? "event")
    pure (rules, sts, ev)
  match parsed with
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]
  | .ok (rules, sts, ev) =>
    let next := stepFast rules sts ev
    Json.mkObj [
      ("ok", .bool true),
      ("cmd", .str "protocolCommitFast"),
      ("fastState", fastStateToJson next),
      ("stateSummary", .arr ((summarizeFastState rules next).map Json.str).toArray)
    ]

/-- 无状态全量日志校验（输入 `history` 按时间正序 oldest-first，内部反转为最新在前）。
    同时使用 `checkFastWithPending`（当 `pendingCalls = []` 时经 `checkFastWithPending_nil` +
    `checkFast_eq_allowed` 证明与全量规范 `allowed` 100% 恒等；存在并发在途调用时精确重放预占决策）。 -/
def handleProtocolCheck (req : Json) : Json :=
  let parsed : Except String (List Rule × List Event × List Call × Call) := do
    let rules ← parseRulesAndPresets req
    let histArr ← (← req.getObjVal? "history").getArr?
    let chronoHist ← histArr.toList.mapM parseEvent
    let pending ← match req.getObjVal? "pendingCalls" with
      | .error _ | .ok Json.null => pure []
      | .ok v => do
        let arr ← v.getArr?
        arr.toList.mapM parseCall
    let call ← parseCall (← req.getObjVal? "call")
    -- Convert chronological [e₁, ..., eₙ] to newest-first [eₙ, ..., e₁]
    pure (rules, chronoHist.reverse, pending, call)
  match parsed with
  | .error e => Json.mkObj [("ok", .bool false), ("error", .str e)]
  | .ok (rules, histNewestFirst, pending, call) =>
    let sts := replayFast rules histNewestFirst
    let allow := checkFastWithPending rules sts pending call
    let vs := (explainFastWithPending rules sts pending call).map fun (id, h) =>
      Json.mkObj [("id", .str id), ("hint", .str h)]
    let thm := if pending.isEmpty then "checkFast_eq_allowed" else "explainFastWithPending_nil_iff"
    Json.mkObj [
      ("ok", .bool true),
      ("cmd", .str "protocolCheck"),
      ("allow", .bool allow),
      ("theorem", .str thm),
      ("violations", .arr vs.toArray),
      ("fastState", fastStateToJson sts),
      ("stateSummary", .arr ((summarizeFastState rules sts).map Json.str).toArray)
    ]

def handleProtocolPresets : Json :=
  let names := [
    ("coding/workspace-sandbox", "Confine Edit/MultiEdit/Write/Delete/NotebookEdit strictly inside the project workspace (fail-closed on outside or unresolvable paths)."),
    ("coding/read-before-edit", "Require successful Read(path) before Edit/MultiEdit/Write(path) on existing files (new-file Write allowed)."),
    ("coding/test-before-push", "Require $host:test_pass since last code edit before git_push."),
    ("coding/fresh-test-before-push", "Require $host:test_pass after latest edit AND within 600s TTL before git_push."),
    ("coding/test-before-stop", "Stop-Gate obligation: if code was modified, require verified $host:test_pass before ending the turn ($lifecycle:stop)."),
    ("coding/anti-loop", "Trip circuit breaker after 5 consecutive edits to the same file (reset via $host:reset_loop)."),
    ("coding/blast-radius", "Cap distinct modified files to 15 per session."),
    ("coding/strict-pack", "Complete coding bundle: workspace-sandbox + read-before-edit (World-Sync) + test-before-push + anti-loop + blast-radius + secret-taint."),
    ("net/secret-taint", "Block outbound network fetches after reading secret files (cleared via $host:declassify)."),
    ("browser/own-page", "Browser agent may only interact with active pages it opened via new_page (invalidated on close_page)."),
    ("browser/close-own-pages", "Stop-Gate obligation: require close_page for every tab opened via new_page before ending the task ($lifecycle:stop)."),
    ("browser/strict-active-tab", "Real Chrome DevTools / Playwright MCP bundle: blocks all implicit active-tab clicks/fills/navigations until new_page/browser_tabs(new), restricts select_page to own tabs, drops back to foreign_tab on close_page, and enforces closing all opened tabs before stopping."),
    ("work/draft-before-send", "Require create_draft before send_email/send_message (each draft sent at most once)."),
    ("work/verifier-gate", "A-class deterministic gate locking B-class verifier: require verify_quality(verdict='pass') after edits before deploy/publish/release."),
    ("work/spend-limit", "Aggregate numeric spend cap (sum_of amount <= 10000) with concurrent non-overcommit reservation.")
  ]
  Json.mkObj [
    ("ok", .bool true),
    ("cmd", .str "protocolPresets"),
    ("presets", .arr (names.map fun (id, summary) =>
      Json.mkObj [("id", .str id), ("summary", .str summary)]).toArray)
  ]

end AgentGuard.Protocol
