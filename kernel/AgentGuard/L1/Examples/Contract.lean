import AgentGuard.Protocol

namespace AgentGuard.L1

namespace Contracts
open AgentGuard.Protocol
/-- Structured counterpart of examples/review-policy.md, compared to the real loader. -/
def contract : List Rule :=
  [{ id := "archive-after-review"
     kind := .requireSince {tools := ["archive_contract"]}
       {tools := ["$host:reviewed"], pred := .and (.atom (.eq (.arg "verdict") (.str "pass")))
         (.atom (.distinct [.arg "author", .arg "reviewer1", .arg "reviewer2"]))}
       (some {earlierField := .composite [.arg "contractId", .arg "version"],
              targetArg := "contractId", targetFields := ["contractId", "version"]}) none true (some 300) }]
end Contracts

end AgentGuard.L1
