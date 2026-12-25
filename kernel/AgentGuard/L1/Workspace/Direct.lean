import AgentGuard.L1.Workspace.Literals

namespace AgentGuard.L1

/-! 工作区的直接禁止项、外发限制和计数上限。 -/
open AgentGuard.Protocol
namespace Project.Bridge
open Intent
set_option maxHeartbeats 3000000
set_option maxRecDepth 8192

def pass (k : RuleKind) (h : List Event) (c : Call) : Bool := check ⟨"", k, none⟩ h c
def args (p : Pred) (ts : List String) : Pattern := { tools := ts, pred := p }
def tools (ts : List String) : Pattern := { tools := ts }

def k0 := RuleKind.deny (args
  (.or (.atom (.startsWith (.arg "path") "/")) (.not (.atom (.existsKey (.arg "path"))))) sandboxed)
def k3 := RuleKind.deny (args
  (.or (.or (.or (.atom (.startsWith (.arg "path") "migrations"))
                 (.atom (.eq (.arg "path") (.str "proxy/Cargo.lock"))))
            (.atom (.startsWith (.arg "path") ".github/workflows")))
       (.atom (.inList (.arg "path") [.str "AGENTS.md",.str "AGENT-PROTOCOL.md"]))) mutations)
def secretTrigger := args
  (.or (.or (.or (.or (.or (.atom (.matches (.arg "path") "*.env"))
                           (.atom (.matches (.arg "path") "*.env.local")))
                      (.atom (.matches (.arg "path") "*.env.production")))
                 (.atom (.matches (.arg "path") "*id_rsa")))
            (.atom (.matches (.arg "path") "*id_ed25519")))
       (.atom (.matches (.arg "path") "*credentials.json"))) ["Read"]
def k6 := RuleKind.forbidAfter secretTrigger (tools outbound)
def k7 := RuleKind.deny (args
  (.not (.atom (.inList (.arg "host") [.str "api.github.com", .str "docs.rs"]))) network)
def k8 := RuleKind.limit (tools metered) 100 .total

theorem k0_iff (h : List Event) (c : Call) : pass k0 h c = true ↔ localOnly c := by
  change (! (matchesTool sandboxed c.tool &&
    (evalAtom c.asEvent (.startsWith (.arg "path") "/") ||
     evalPred c.asEvent (.not (.atom (.existsKey (.arg "path"))))))) = true ↔ _
  rw [negative, Bool.and_eq_true, literal_tools sandboxed (by decide +kernel),
    Bool.or_eq_true, starts, noField, not_and, not_or, and_comm]
  rfl

theorem k3_iff (h : List Event) (c : Call) : pass k3 h c = true ↔ immutable c := by
  simp only [pass, k3, check, args, matchesCall, negative, Bool.and_eq_true, not_and,
    literal_tools mutations (by decide +kernel), evalPred, Bool.or_eq_true, starts, belongs]
  change (c.tool ∈ mutations → ¬ (((hasPrefix (c.args.lookup "path") "migrations" ∨
    (c.args.lookup "path" == some (.str "proxy/Cargo.lock")) = true) ∨ _) ∨ _)) ↔ _
  rw [beq_iff_eq]
  rfl

theorem k7_iff (h : List Event) (c : Call) : pass k7 h c = true ↔ hostListed c := by
  simp only [pass,k7,check,args,matchesCall,negative,Bool.and_eq_true,not_and,
    literal_tools network (by decide +kernel),evalPred,belongs]
  constructor
  · intro hn hc
    exact Classical.byContradiction (hn hc)
  · exact fun hn hc hnot => hnot (hn hc)

theorem secret_match (e : Event) : matchesEvent secretTrigger e = true ↔ secretRead e := by
  simp only [secretTrigger,args,matchesEvent,Bool.not_true,Bool.false_or,Bool.and_eq_true,
    single "Read" (by decide +kernel),evalPred,Bool.or_eq_true,
    ends "*.env" ".env" (by decide +kernel),
    ends "*.env.local" ".env.local" (by decide +kernel),
    ends "*.env.production" ".env.production" (by decide +kernel),
    ends "*id_rsa" "id_rsa" (by decide +kernel),
    ends "*id_ed25519" "id_ed25519" (by decide +kernel),
    ends "*credentials.json" "credentials.json" (by decide +kernel),
    secretRead,sensitive,and_assoc]

theorem taint_spec (h : List Event) :
    specForbidActive secretTrigger none h = true ↔ ∃ e ∈ h, secretRead e := by
  induction h with
  | nil => simp [specForbidActive]
  | cons e h ih =>
    cases hit : matchesEvent secretTrigger e with
    | true =>
      exact iff_of_true (by simp [specForbidActive, hit]) ⟨e,List.mem_cons_self,(secret_match e).mp hit⟩
    | false =>
      have no : ¬ secretRead e := fun ok => Bool.eq_false_iff.mp hit ((secret_match e).mpr ok)
      simp [specForbidActive, hit, ih, no]

theorem k6_iff (h : List Event) (c : Call) : pass k6 h c = true ↔ notTainted h c := by
  change (if !matchesCall (tools outbound) c then true else !specForbidActive secretTrigger none h)
    = true ↔ _
  rw [gate,negative,taint_spec]
  simp only [matchesCall,tools,evalPred,Bool.and_true,literal_tools outbound (by decide +kernel),notTainted]

theorem counts (e : Event) : matchesEvent (tools metered) e = charged e := by
  apply Bool.eq_iff_iff.mpr
  simp only [matchesEvent,tools,evalPred,Bool.and_true,Bool.not_true,Bool.false_or,Bool.and_eq_true,
    charged,List.contains_iff_mem,literal_tools metered (by decide +kernel)]

theorem count_spec (h : List Event) : specLimitTotal (tools metered) none h = h.countP charged := by
  induction h with
  | nil => rfl
  | cons e h ih => simp [specLimitTotal,isUnboundInvalid,counts,ih,List.countP_cons]

theorem k8_iff (h : List Event) (c : Call) : pass k8 h c = true ↔ underBudget h c := by
  change (if !matchesCall (tools metered) c then true else
    decide (specLimitTotal (tools metered) none h < 100)) = true ↔ _
  rw [gate,decide_eq_true_eq,count_spec]
  simp only [matchesCall,tools,evalPred,Bool.and_true,literal_tools metered (by decide +kernel),underBudget]

end Project.Bridge

end AgentGuard.L1
