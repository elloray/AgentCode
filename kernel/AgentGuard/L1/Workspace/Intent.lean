import AgentGuard.L1.Workspace.History

namespace AgentGuard.L1

/-!
工作区 9 条规则的人工解释。以下定义只用 Call / Event 字段、列表、值相等、
字符串前后缀和 History 中用分解与计数定义的数学关系，不使用规则解释器。
这是对可观察记录的要求，未断言任何字段描述了真实世界。
-/
open AgentGuard.Protocol
namespace Project.Intent

def mutations : List String := ["Edit","MultiEdit","Write","Delete"]
def editing : List String := ["Edit","MultiEdit","Write"]
def sandboxed : List String := ["Edit","MultiEdit","Write","Delete","NotebookEdit"]
def network : List String :=
  ["WebFetch","WebSearch","http_request","http_fetch","fetch","new_page","navigate_page","browser_navigate"]
def outbound : List String := network ++ ["git_push"]
def metered : List String := ["Read","Edit","MultiEdit","Write","Delete","Bash","git_push"] ++ network

def hasPrefix (path : Option Val) (s : String) : Prop :=
  ∃ x, path = some (.str x) ∧ s.toList <+: x.toList
def hasSuffix (path : Option Val) (s : String) : Prop :=
  ∃ x, path = some (.str x) ∧ s.toList <:+ x.toList
def among (arg : Option Val) (vs : List Val) : Prop := ∃ v, arg = some v ∧ v ∈ vs
def protectedPath (p : Option Val) : Prop :=
  ((hasPrefix p "migrations" ∨ p = some (.str "proxy/Cargo.lock")) ∨ hasPrefix p ".github/workflows") ∨
    among p [.str "AGENTS.md",.str "AGENT-PROTOCOL.md"]
def sensitive (p : Option Val) : Prop :=
  ((((hasSuffix p ".env" ∨ hasSuffix p ".env.local") ∨ hasSuffix p ".env.production") ∨
    hasSuffix p "id_rsa") ∨ hasSuffix p "id_ed25519") ∨ hasSuffix p "credentials.json"

def readAt (path : Val) (e : Event) : Prop :=
  e.ok = true ∧ e.call.tool = "Read" ∧ e.call.args.lookup "metadata_only" ≠ some (.bool true) ∧
  e.out.lookup "metadata_only" ≠ some (.bool true) ∧
  e.call.args.lookup "path" = some path
def fileChanged (path : Val) (e : Event) : Prop :=
  e.ok = true ∧ e.call.tool = "$host:file_changed" ∧ e.call.args.lookup "path" = some path
def tested (e : Event) : Prop := e.ok = true ∧ e.call.tool = "$host:test_pass"
def changed (e : Event) : Prop := e.ok = true ∧ e.call.tool ∈ mutations
def secretRead (e : Event) : Prop :=
  e.ok = true ∧ e.call.tool = "Read" ∧ sensitive (e.call.args.lookup "path")
def approval (branch : Val) (e : Event) : Bool :=
  e.ok && e.call.tool == "$host:approve" && e.call.args.lookup "branch" == some branch
def used (branch : Val) (e : Event) : Bool :=
  e.ok && e.call.tool == "git_push" && !(e.call.args.lookup "force" == some (.bool false)) &&
    e.call.args.lookup "branch" == some branch
def charged (e : Event) : Bool := e.ok && metered.contains e.call.tool

def localOnly (c : Call) : Prop :=
  c.tool ∈ sandboxed → c.args.lookup "path" ≠ none ∧ ¬ hasPrefix (c.args.lookup "path") "/"
def priorRead (h : List Event) (c : Call) : Prop :=
  c.tool ∈ editing → c.args.lookup "file_exists" ≠ some (.bool false) →
    ∃ path, c.args.lookup "path" = some path ∧ Since (readAt path) (fileChanged path) h
def stopClean (h : List Event) (c : Call) : Prop :=
  c.tool = "$lifecycle:stop" → ¬Since changed tested h
def immutable (c : Call) : Prop := c.tool ∈ mutations → ¬ protectedPath (c.args.lookup "path")
def protectedPush (h : List Event) (c : Call) : Prop :=
  c.tool = "git_push" →
    (c.args.lookup "branch" = none ∨
     among (c.args.lookup "branch") [.str "main",.str "master",.str "production"]) →
    Since tested changed h
def approved (h : List Event) (c : Call) : Prop :=
  c.tool = "git_push" → c.args.lookup "force" ≠ some (.bool false) →
    ∃ b, c.args.lookup "branch" = some b ∧ Surplus (approval b) (used b) 0 h
def notTainted (h : List Event) (c : Call) : Prop :=
  c.tool ∈ outbound → ¬ ∃ e ∈ h, secretRead e
def hostListed (c : Call) : Prop :=
  c.tool ∈ network → among (c.args.lookup "host") [.str "api.github.com", .str "docs.rs"]
def underBudget (h : List Event) (c : Call) : Prop :=
  c.tool ∈ metered → h.countP charged < 100

def Permitted (h : List Event) (c : Call) : Prop :=
  localOnly c ∧ priorRead h c ∧ stopClean h c ∧ immutable c ∧ protectedPush h c ∧
  approved h c ∧ notTainted h c ∧ hostListed c ∧ underBudget h c

def Conforms (log : List Event) : Prop :=
  ∀ newer e older, log = newer ++ e :: older → Permitted older e.call

end Project.Intent

end AgentGuard.L1
