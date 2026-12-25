import AgentGuard.Protocol

/-!
Regression checks for the current agent-protocol kernel.
以下命题只描述协议内核的判定结果。不会打开浏览器、写业务数据或发送邮件。
每个检查都使用仓库的实际预设。缺失预设或空规则集会返回 none。
历史按最近事件在前排列，符合 Protocol.allowed 的定义。
-/

namespace ScopeChecks
open AgentGuard.Protocol

private def archive : ToolDeclaration :=
  { name := "archive", version := "1", effect := "external", inputs := ["doc"], outputs := ["receipt"], success := "ok" }

private def archiveGate : MetaRule :=
  { id := "review", kind := "requireSince", forEffect := "external", targets := ["archive"] }

theorem effect_projection_cannot_drop_new_tool :
    metaSelection [archive] archiveGate = true ∧
    metaSelection [archive, { archive with name := "send" }] archiveGate = false ∧
    validDeclaration { archive with outputs := [] } = false := by
  decide +kernel

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000

/-- 若两个真实情形产生同一份可见输入，而要求的判断不同，
    只接收这份输入的确定性判定器就无法对所有真实情形都做对。 -/
theorem indistinguishable_inputs {World Obs : Type}
    (observe : World → Obs) (required : World → Bool) (a b : World)
    (same : observe a = observe b) (different : required a ≠ required b) :
    ¬ ∃ judge : Obs → Bool, ∀ w, judge (observe w) = required w := by
  rintro ⟨judge, correct⟩
  apply different
  calc
    required a = judge (observe a) := (correct a).symm
    _ = judge (observe b) := congrArg judge same
    _ = required b := correct b

private def decision (preset : String) (history : List Event) (next : Call) : Option Bool :=
  match presetRules preset with
  | .ok (r :: rs) => some (allowed (r :: rs) history next)
  | _ => none

private def pendingDecision (preset : String) (pending : List Call) (next : Call) : Option Bool :=
  match presetRules preset with
  | .ok (r :: rs) =>
      let rules := r :: rs
      some (checkFastWithPending rules (replayFast rules []) pending next)
  | _ => none

private def call (name : String) (args : Fields := []) : Call := {tool := name, args}
private def event (c : Call) (out : Fields := []) (ok := true) : Event := {call := c, ok, out}
private def finish := call "$lifecycle:stop"
private def browser := "browser/strict-active-tab"
private def path : Fields := [("path", .str "note.txt")]
private def tab : Fields := [("pageId", .num 17)]
private def draft : Fields := [("draftId", .str "local-1")]

/-- 对照组，编辑已有文件前的读取证据按路径生效。 -/
theorem edit_requires_read :
    decision "coding/read-before-edit" [] (call "Edit" path) = some false ∧
    decision "coding/read-before-edit" [event (call "Read" path)] (call "Edit" path) = some true := by
  decide +kernel

/-- 对照组，已提交的编辑产生结束前的测试义务。 -/
theorem edit_requires_test_at_stop :
    decision "coding/test-before-stop" [event (call "Edit" path)] finish = some false := by
  decide +kernel


theorem edit_in_flight_blocks_stop :
    pendingDecision "coding/test-before-stop" [call "Edit" path] finish = some false := by
  decide +kernel

/-- 对照组，带有页签标识的新开页会产生结束义务。 -/
theorem identified_page_blocks_stop :
    decision browser [event (call "new_page") tab] finish = some false := by
  decide +kernel


theorem unidentified_page_blocks_stop :
    decision browser [event (call "new_page")] finish = some false := by
  decide +kernel


theorem foreign_tabs_are_protected :
    decision browser [] (call "select_page" tab) = some false ∧
    decision browser [] (call "close_page" tab) = some false := by
  decide +kernel

/-- 对照组，内核明确收到失败标记时不会生成草稿证据。 -/
theorem failed_draft_blocks_send :
    decision "work/draft-before-send" [event (call "create_draft") draft false]
      (call "send_email" draft) = some false := by
  decide +kernel

/-- 对照组，同一份草稿一次成功发送后不能再次发送。 -/
theorem second_send_blocked :
    decision "work/draft-before-send"
      [event (call "send_email" draft), event (call "create_draft") draft]
      (call "send_email" draft) = some false := by
  decide +kernel

private def document (name : String) (version : Nat := 1) : Fields :=
  [("doc", .str name), ("version", .num version)]

private def verdict (doc v : String) : Event :=
  event (call "verify_quality" (document doc)) [("verdict", .str v)]

theorem verifier_is_object_scoped :
    decision "work/verifier-gate" [verdict "A" "pass"] (call "publish" (document "A")) = some true ∧
    decision "work/verifier-gate" [verdict "A" "pass"] (call "publish" (document "B")) = some false ∧
    decision "work/verifier-gate" [verdict "A" "pass"] (call "publish" (document "A" 2)) = some false ∧
    decision "work/verifier-gate" [verdict "A" "fail", verdict "A" "pass"]
      (call "publish" (document "A")) = some false := by
  decide +kernel

private def reviewIds : AtomPred := .distinct [.arg "author", .arg "r1", .arg "r2"]

theorem independent_review_ids :
    evalAtom (event (call "review" [("author",.str "a"),("r1",.str "b"),("r2",.str "c")])) reviewIds = true ∧
    evalAtom (event (call "review" [("author",.str "a"),("r1",.str "b"),("r2",.str "b")])) reviewIds = false ∧
    evalAtom (event (call "review" [("author",.str "a"),("r1",.str "a"),("r2",.str "b")])) reviewIds = false ∧
    evalAtom (event (call "review" [("author",.str "a"),("r1",.str "b")])) reviewIds = false := by
  decide +kernel

private def embargo : MetaRule :=
  { id := "hold", kind := "forbidAfter", targets := ["archive"], evidence := ["inspect", "audit"] }
private def triggers : Pattern := { tools := ["inspect", "audit"] }

theorem embargo_requires_every_trigger :
    metaForbid embargo triggers none none = true ∧
    metaForbid embargo {tools := ["inspect"]} none none = false ∧
    metaForbid embargo triggers (some {tools := ["*"]}) none = false ∧
    metaForbid embargo triggers (some {tools := ["inspect"]}) none = false := by
  decide +kernel

theorem embargo_release_is_explicit :
    let clear : Pattern := { tools := ["$host:released"] }
    metaForbid embargo triggers (some clear) none = false ∧
    metaForbid {embargo with allowedClears := clear.tools} triggers (some clear) none = true ∧
    metaForbid {embargo with allowedClears := clear.tools} { tools := ["*"] } (some clear) none = false := by
  decide +kernel

private def closeStep : WorkflowTransition :=
  ⟨"draft", {tools := ["lock"]}, "closed"⟩
private def closeRule (ts : List WorkflowTransition) : Rule :=
  { id := "closing", kind := .workflow "draft" ts [("closed", {tools := ["archive"]})] }
private def closeMeta : MetaRule :=
  { id := "guard", kind := "workflow", targets := ["archive"], inState := some "closed",
    witness := some [event (call "lock")] }

theorem ordered_workflow_reachability :
    metaSatisfied [closeRule [closeStep]] closeMeta = true ∧
    metaSatisfied [closeRule [{closeStep with fromState := "other"}]] closeMeta = false ∧
    metaSatisfied [closeRule [{closeStep with toState := "draft"}, closeStep]] closeMeta = false ∧
    metaSatisfied [closeRule [closeStep], {id := "block", kind := .deny {tools := ["lock"]}}]
      closeMeta = false := by
  decide +kernel

theorem page_open_requires_unambiguous_identity :
    pageOpenValid true false [4,97] [3] (some [4,5,97]) none 5 = true ∧
    pageOpenValid true false [4,97] [3] (some [4,5,97]) (some 97) 5 = false ∧
    pageOpenValid true false [4,97] [3] (some [4,5,6,97]) none 5 = false ∧
    pageOpenValid true false [4,97] [3] (some [4,5]) none 5 = false ∧
    pageOpenValid true false [4,97] [3] (some [4,5,5,97]) none 5 = false := by
  decide +kernel

theorem stable_delta_never_reassigns_foreign_or_retired :
    pageOpenValid true true [4,97] [3] none (some 5) 5 = true ∧
    pageOpenValid true true [4,97] [3] none (some 97) 97 = false ∧
    pageOpenValid true true [4,97] [3] none (some 3) 3 = false ∧
    pageOpenValid false true [] [] none (some 5) 5 = false ∧
    pageOpenValid true false [4,97] [3] none (some 5) 5 = false := by
  decide +kernel

theorem typed_receipt_requires_valid_id :
    let d := { archive with outputTypes := [("receipt", "id")] }
    let c := call "archive" [("doc", .num 2)]
    contractSuccess d (event c [("receipt", .num 18446744073709551615)]) = true ∧
    contractSuccess d (event c [("receipt", .bool true)]) = false ∧
    contractSuccess d (event c [("receipt", .num (-1))]) = false ∧
    contractSuccess d (event c []) = false := by
  decide +kernel

theorem missing_predicate_field_is_invalid :
    validDeclaration { archive with successWhen := .not (.atom (.eq (.out "reciept") (.bool false))) }
      = false := by
  decide +kernel

theorem clause_history_cannot_assume_a_denied_step :
    let s : ClauseCase := ⟨[event (call "lock")], call "archive"⟩
    s.executable [] [] = true ∧
    s.executable [{id := "block", kind := .deny {tools := ["lock"]}}] [] = false := by
  decide +kernel

theorem metadata_cannot_authorize_edit :
    decision "coding/read-before-edit"
      [event (call "Read" (("metadata_only", .bool true) :: path))] (call "Edit" path) = some false := by
  decide +kernel

theorem bad_rule_field_rejected :
    let d : ToolDeclaration := {name := "file", version := "1", effect := "write", inputs := ["doc"], outputs := [], success := "ok"}
    ruleDeclared [d] {id := "typo", kind := .deny {tools := ["file"], pred := .not (.atom (.eq (.arg "dco") (.str "hidden")))}} = false := by
  decide +kernel

private def requireArchive : Rule :=
  { id := "filed", kind := .requireSince {tools := ["$lifecycle:stop"]} {tools := ["archive"]} }

theorem terminal_receipt_is_not_optional :
    ruleDeclared [archive] requireArchive = true ∧
    allowed [requireArchive] [] {tool := "$lifecycle:stop", args := []} = false ∧
    allowed [requireArchive] [{call := {tool := "archive", args := []}, ok := false, out := []}]
      {tool := "$lifecycle:stop", args := []} = false ∧
    allowed [requireArchive] [{call := {tool := "archive", args := []}, ok := true, out := []}]
      {tool := "$lifecycle:stop", args := []} = true := by
  decide +kernel

-- Both native Chrome return shapes seen on the real dependency review.
private def targetSnapshot : Pattern :=
  { tools := ["take_snapshot", "click"]
    pred := .and (.atom (.existsKey (.out "snapshot.id")))
      (.and (.atom (.eq (.out "snapshot.role") (.str "RootWebArea")))
            (.atom (.eq (.out "snapshot.url") (.str "target")))) }

theorem navigation_is_not_a_snapshot :
    let r : Rule := {id := "review", kind := .requireSince {tools := ["$lifecycle:stop"]} targetSnapshot}
    let stop := call "$lifecycle:stop"
    let read : List (String × Val) :=
      [("snapshot.id", .str "2_0"), ("snapshot.role", .str "RootWebArea"), ("snapshot.url", .str "target")]
    allowed [r] [event (call "take_snapshot") read] stop = true ∧
    allowed [r] [event (call "click") read] stop = true ∧
    allowed [r] [event (call "click") [("navigatedToUrl", .str "target")]] stop = false ∧
    allowed [r] [event (call "click") [("snapshot.url", .str "target")]] stop = false ∧
    allowed [r] [{call := call "click", ok := false, out := read}] stop = false ∧
    allowed [r] [event (call "list_pages") read] stop = false := by
  decide +kernel

#print axioms navigation_is_not_a_snapshot
#print axioms terminal_receipt_is_not_optional
#print axioms metadata_cannot_authorize_edit
#print axioms bad_rule_field_rejected
#print axioms missing_predicate_field_is_invalid
#print axioms clause_history_cannot_assume_a_denied_step
#print axioms embargo_requires_every_trigger
#print axioms embargo_release_is_explicit
#print axioms ordered_workflow_reachability
#print axioms page_open_requires_unambiguous_identity
#print axioms stable_delta_never_reassigns_foreign_or_retired
#print axioms typed_receipt_requires_valid_id
#print axioms effect_projection_cannot_drop_new_tool
#print axioms independent_review_ids
#print axioms indistinguishable_inputs
#print axioms edit_requires_read
#print axioms edit_requires_test_at_stop
#print axioms edit_in_flight_blocks_stop
#print axioms identified_page_blocks_stop
#print axioms unidentified_page_blocks_stop
#print axioms foreign_tabs_are_protected
#print axioms failed_draft_blocks_send
#print axioms second_send_blocked
#print axioms verifier_is_object_scoped

end ScopeChecks
