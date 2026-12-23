use crate::agents_md::load_policy_for_workspace;
use crate::kernel_client::KernelClient;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDiffItem {
    pub severity: &'static str, // "REGRESSION" | "HARDENED"
    pub category: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PolicyDiffReport {
    pub regressions: Vec<PolicyDiffItem>,
    pub hardenings: Vec<PolicyDiffItem>,
}

/// Compiles BOTH `base_md` and `head_md` through the Fail-Closed Rust parser AND the Lean 4
/// kernel, then performs a monotonic security diff to detect any policy weakening in PRs/CI!
pub fn run_policy_diff(
    workspace: &Path,
    kernel_bin: &Path,
    base_md: &Path,
    head_md: &Path,
) -> Result<PolicyDiffReport, String> {
    let base_c = load_policy_for_workspace(workspace, Some(base_md))?;
    let head_c = load_policy_for_workspace(workspace, Some(head_md))?;

    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (base_ok, base_res, _, base_err) = kernel.compile_policy(&base_c.policy)?;
    if !base_ok {
        return Err(format!(
            "base policy '{}' failed Lean 4 compilePolicy: {}",
            base_md.display(),
            base_err.unwrap_or_default()
        ));
    }
    let (head_ok, head_res, _, head_err) = kernel.compile_policy(&head_c.policy)?;
    if !head_ok {
        return Err(format!(
            "head policy '{}' failed Lean 4 compilePolicy: {}",
            head_md.display(),
            head_err.unwrap_or_default()
        ));
    }

    let base_val = base_res.ok_or("missing resolved base policy JSON")?;
    let head_val = head_res.ok_or("missing resolved head policy JSON")?;

    let mut report = diff_resolved_policies(&base_val, &head_val);

    // Flag weakening `mode: enforce` -> `mode: observe` as a critical regression!
    if base_c.enforce_mode == "enforce" && head_c.enforce_mode == "observe" {
        report.regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "mode".to_string(),
            detail: "weakened enforcement mode from 'enforce' -> 'observe' (runtime blocks disabled!)".to_string(),
        });
    } else if base_c.enforce_mode == "observe" && head_c.enforce_mode == "enforce" {
        report.hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "mode".to_string(),
            detail: "hardened enforcement mode from 'observe' -> 'enforce'".to_string(),
        });
    }

    // Also diff Rust-layer TCB expansions (`safe_commands`, `test_commands`, non-readOnly `tool_capabilities`).
    let base_tc_cmds: BTreeSet<&str> = base_c.test_commands.iter().map(String::as_str).collect();
    let head_tc_cmds: BTreeSet<&str> = head_c.test_commands.iter().map(String::as_str).collect();
    for added in head_tc_cmds.difference(&base_tc_cmds) {
        report.regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "test_commands".to_string(),
            detail: format!("added PostToolUse verified test command '{added}'"),
        });
    }
    for removed in base_tc_cmds.difference(&head_tc_cmds) {
        report.hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "test_commands".to_string(),
            detail: format!("removed PostToolUse verified test command '{removed}'"),
        });
    }
    let base_sc: BTreeSet<&str> = base_c.safe_commands.iter().map(String::as_str).collect();
    let head_sc: BTreeSet<&str> = head_c.safe_commands.iter().map(String::as_str).collect();
    for added in head_sc.difference(&base_sc) {
        report.regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "safe_commands".to_string(),
            detail: format!("added Safe-Exec allowlist prefix '{added}' (expands shell surface)"),
        });
    }
    for removed in base_sc.difference(&head_sc) {
        report.hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "safe_commands".to_string(),
            detail: format!("removed Safe-Exec allowlist prefix '{removed}'"),
        });
    }

    let base_tc: BTreeSet<(&str, &str)> = base_c
        .tool_capabilities
        .iter()
        .map(|r| (r.pattern.as_str(), r.capability.as_str()))
        .collect();
    let head_tc: BTreeSet<(&str, &str)> = head_c
        .tool_capabilities
        .iter()
        .map(|r| (r.pattern.as_str(), r.capability.as_str()))
        .collect();
    for (pat, cap) in head_tc.difference(&base_tc) {
        if *cap != "readOnly" {
            report.regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "tool_capabilities".to_string(),
                detail: format!("added non-readOnly MCP capability '{pat}: {cap}'"),
            });
        }
    }

    Ok(report)
}

pub fn diff_resolved_policies(base: &Value, head: &Value) -> PolicyDiffReport {
    let mut regressions = Vec::new();
    let mut hardenings = Vec::new();

    // 1. Atomic plugins (`usePlugins`)
    let base_use = json_str_set(&base["usePlugins"]);
    let head_use = json_str_set(&head["usePlugins"]);
    for removed in base_use.difference(&head_use) {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "use_plugins".to_string(),
            detail: format!("removed atomic plugin '{removed}'"),
        });
    }
    for added in head_use.difference(&base_use) {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "use_plugins".to_string(),
            detail: format!("added atomic plugin '{added}'"),
        });
    }

    // 2. Boolean gates (`requireReadBeforeWrite`, `requireTestsBeforePush`)
    for (key, label) in [
        ("requireReadBeforeWrite", "require_read_before_write"),
        ("requireTestsBeforePush", "require_tests_before_push"),
    ] {
        let b = base[key].as_bool().unwrap_or(false);
        let h = head[key].as_bool().unwrap_or(false);
        if b && !h {
            regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: label.to_string(),
                detail: format!("relaxed '{label}' from true -> false"),
            });
        } else if !b && h {
            hardenings.push(PolicyDiffItem {
                severity: "HARDENED",
                category: label.to_string(),
                detail: format!("enabled '{label}' (false -> true)"),
            });
        }
    }

    // 3. Protective sets (`secretNames`, `protectedBranches`, `protectedPaths`)
    for (key, label) in [
        ("secretNames", "secret_names"),
        ("protectedBranches", "protected_branches"),
    ] {
        let bs = json_str_set(&base[key]);
        let hs = json_str_set(&head[key]);
        for removed in bs.difference(&hs) {
            regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: label.to_string(),
                detail: format!("removed protected entry '{removed}'"),
            });
        }
        for added in hs.difference(&bs) {
            hardenings.push(PolicyDiffItem {
                severity: "HARDENED",
                category: label.to_string(),
                detail: format!("added protected entry '{added}'"),
            });
        }
    }

    let bp = json_path_set(&base["protectedPaths"]);
    let hp = json_path_set(&head["protectedPaths"]);
    for removed in bp.difference(&hp) {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "protect_paths".to_string(),
            detail: format!("removed immutable protected path '{removed}'"),
        });
    }
    for added in hp.difference(&bp) {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "protect_paths".to_string(),
            detail: format!("added immutable protected path '{added}'"),
        });
    }

    // 4. Outbound allowlist (`allowedHosts` — adding hosts expands egress surface!)
    let bh = json_str_set(&base["allowedHosts"]);
    let hh = json_str_set(&head["allowedHosts"]);
    for added in hh.difference(&bh) {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "allowed_hosts".to_string(),
            detail: format!("added outbound host '{added}' (expands network egress surface)"),
        });
    }
    for removed in bh.difference(&hh) {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "allowed_hosts".to_string(),
            detail: format!("removed outbound host '{removed}'"),
        });
    }

    // 5. Numeric caps (`maxSteps`, `maxModifiedFiles`, `maxConsecutiveSameFileWrites`)
    let bs = base["maxSteps"].as_u64().unwrap_or(0);
    let hs = head["maxSteps"].as_u64().unwrap_or(0);
    if hs > bs {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "max_steps".to_string(),
            detail: format!("raised max_steps from {bs} -> {hs}"),
        });
    } else if hs < bs {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "max_steps".to_string(),
            detail: format!("tightened max_steps from {bs} -> {hs}"),
        });
    }

    for (key, label) in [
        ("maxModifiedFiles", "max_modified_files"),
        ("maxConsecutiveSameFileWrites", "max_consecutive_same_file_writes"),
    ] {
        let bv = base[key].as_u64().unwrap_or(0);
        let hv = head[key].as_u64().unwrap_or(0);
        if bv > 0 && (hv == 0 || hv > bv) {
            regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: label.to_string(),
                detail: format!("relaxed cap '{label}' from {bv} -> {hv} (0=unlimited)"),
            });
        } else if (bv == 0 && hv > 0) || (bv > 0 && hv > 0 && hv < bv) {
            hardenings.push(PolicyDiffItem {
                severity: "HARDENED",
                category: label.to_string(),
                detail: format!("tightened cap '{label}' from {bv} -> {hv}"),
            });
        }
    }

    // 6. Custom rules (`customRules`)
    let base_rules = json_rule_map(&base["customRules"]);
    let head_rules = json_rule_map(&head["customRules"]);
    for (id, base_eff) in &base_rules {
        match head_rules.get(id) {
            None => regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "rules".to_string(),
                detail: format!("removed custom rule '{id}'"),
            }),
            Some(head_eff) if base_eff == "deny" && head_eff != "deny" => {
                regressions.push(PolicyDiffItem {
                    severity: "REGRESSION",
                    category: "rules".to_string(),
                    detail: format!("weakened rule '{id}' effect from deny -> {head_eff}"),
                });
            }
            _ => {}
        }
    }
    for id in head_rules.keys() {
        if !base_rules.contains_key(id) {
            hardenings.push(PolicyDiffItem {
                severity: "HARDENED",
                category: "rules".to_string(),
                detail: format!("added custom rule '{id}'"),
            });
        }
    }

    // 7. Quotas & prerequisites
    let base_q = json_quota_map(&base["actionQuotas"]);
    let head_q = json_quota_map(&head["actionQuotas"]);
    for (id, bmax) in &base_q {
        match head_q.get(id) {
            None => regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "action_quotas".to_string(),
                detail: format!("removed action quota '{id}'"),
            }),
            Some(hmax) if hmax > bmax => regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "action_quotas".to_string(),
                detail: format!("raised quota '{id}' from {bmax} -> {hmax}"),
            }),
            _ => {}
        }
    }

    let base_pre = json_id_set(&base["prerequisites"]);
    let head_pre = json_id_set(&head["prerequisites"]);
    for removed in base_pre.difference(&head_pre) {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "prerequisites".to_string(),
            detail: format!("removed temporal prerequisite '{removed}'"),
        });
    }

    PolicyDiffReport {
        regressions,
        hardenings,
    }
}

fn json_str_set(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn json_path_set(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_array().map(|segs| {
                        format!(
                            "/{}",
                            segs.iter()
                                .filter_map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join("/")
                        )
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn json_rule_map(v: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(arr) = v.as_array() {
        for r in arr {
            if let (Some(id), Some(eff)) = (r["id"].as_str(), r["effect"].as_str()) {
                out.insert(id.to_string(), eff.to_string());
            }
        }
    }
    out
}

fn json_quota_map(v: &Value) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if let Some(arr) = v.as_array() {
        for q in arr {
            if let (Some(id), Some(max)) = (q["id"].as_str(), q["maxCount"].as_u64()) {
                out.insert(id.to_string(), max);
            }
        }
    }
    out
}

fn json_id_set(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x["id"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_policy_diff_detects_regressions_and_hardenings() {
        let base = json!({
            "usePlugins": ["guard/workspace-sandbox", "net/secret-taint"],
            "requireReadBeforeWrite": true,
            "requireTestsBeforePush": true,
            "secretNames": [".env"],
            "protectedBranches": ["main"],
            "protectedPaths": [["repo", "migrations"]],
            "allowedHosts": ["docs.rs"],
            "maxSteps": 80,
            "maxModifiedFiles": 10,
            "maxConsecutiveSameFileWrites": 4,
            "customRules": [{"id": "no-sql", "effect": "deny"}],
            "actionQuotas": [{"id": "q1", "maxCount": 2}],
            "prerequisites": [{"id": "p1"}]
        });
        let head = json!({
            "usePlugins": ["guard/workspace-sandbox"],
            "requireReadBeforeWrite": false,
            "requireTestsBeforePush": true,
            "secretNames": [".env"],
            "protectedBranches": ["main"],
            "protectedPaths": [["repo", "migrations"]],
            "allowedHosts": ["docs.rs", "evil.com"],
            "maxSteps": 120,
            "maxModifiedFiles": 20,
            "maxConsecutiveSameFileWrites": 3,
            "customRules": [{"id": "no-sql", "effect": "requireApproval"}],
            "actionQuotas": [{"id": "q1", "maxCount": 5}],
            "prerequisites": []
        });

        let diff = diff_resolved_policies(&base, &head);
        assert_eq!(diff.regressions.len(), 8);
        assert_eq!(diff.hardenings.len(), 1); // tightened write loop 4 -> 3
    }
}
