use crate::kernel_client::KernelClient;
use crate::protocol::{self, ProtocolSpec};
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

/// Compiles BOTH `base_md` and `head_md` through the fail-closed parser AND the Lean 4
/// Universal Protocol kernel, then performs a monotonic security diff to catch any weakening in PRs/CI!
pub fn run_policy_diff(
    workspace: &Path,
    kernel_bin: &Path,
    base_md: &Path,
    head_md: &Path,
) -> Result<PolicyDiffReport, String> {
    let base_proto = protocol::load_spec(workspace, Some(base_md))?;
    let head_proto = protocol::load_spec(workspace, Some(head_md))?;
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    diff_protocol_specs(&mut kernel, base_proto.as_ref(), head_proto.as_ref())
}

fn diff_protocol_specs(
    kernel: &mut KernelClient,
    base: Option<&ProtocolSpec>,
    head: Option<&ProtocolSpec>,
) -> Result<PolicyDiffReport, String> {
    let mut regressions = Vec::new();
    let mut hardenings = Vec::new();

    match (base, head) {
        (Some(b), None) => {
            regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "agent_protocol".to_string(),
                detail: format!(
                    "removed entire ```agent-protocol``` contract (had {} preset(s), {} custom rule(s))",
                    b.presets.len(),
                    b.raw_rules.len()
                ),
            });
            return Ok(PolicyDiffReport {
                regressions,
                hardenings,
            });
        }
        (None, Some(h)) => {
            hardenings.push(PolicyDiffItem {
                severity: "HARDENED",
                category: "agent_protocol".to_string(),
                detail: format!(
                    "added ```agent-protocol``` contract ({} preset(s), {} custom rule(s))",
                    h.presets.len(),
                    h.raw_rules.len()
                ),
            });
            return Ok(PolicyDiffReport {
                regressions,
                hardenings,
            });
        }
        (None, None) => {
            return Ok(PolicyDiffReport {
                regressions,
                hardenings,
            });
        }
        (Some(b), Some(h)) => {
            if b.context_anchor && !h.context_anchor {
                regressions.push(PolicyDiffItem {
                    severity: "REGRESSION",
                    category: "context_anchor".to_string(),
                    detail: "disabled 'context_anchor' (true -> false)".to_string(),
                });
            } else if !b.context_anchor && h.context_anchor {
                hardenings.push(PolicyDiffItem {
                    severity: "HARDENED",
                    category: "context_anchor".to_string(),
                    detail: "enabled 'context_anchor' (false -> true)".to_string(),
                });
            }
            if !b.allow_raw_shell && h.allow_raw_shell {
                regressions.push(PolicyDiffItem {
                    severity: "REGRESSION",
                    category: "allow_raw_shell".to_string(),
                    detail: "enabled 'allow_raw_shell: true' (disables Safe-Exec shell barrier!)"
                        .to_string(),
                });
            } else if b.allow_raw_shell && !h.allow_raw_shell {
                hardenings.push(PolicyDiffItem {
                    severity: "HARDENED",
                    category: "allow_raw_shell".to_string(),
                    detail: "disabled 'allow_raw_shell' (re-enabled Safe-Exec shell barrier)"
                        .to_string(),
                });
            }
            diff_protocol_directives(b, h, &mut regressions, &mut hardenings);
            let metas = |p: &ProtocolSpec| {
                p.raw_rules
                    .iter()
                    .filter(|r| r["kind"] == "meta" || r["kind"] == "clause")
                    .cloned()
                    .collect::<Vec<_>>()
            };
            for (category, changed) in [
                ("aliases", b.adapter.aliases != h.adapter.aliases),
                ("extractors", b.adapter.extractors != h.adapter.extractors),
                ("contracts", b.contracts != h.contracts),
                ("meta", metas(b) != metas(h)),
                (
                    "approval_wait",
                    b.wait_approval_secs != h.wait_approval_secs,
                ),
            ] {
                if changed {
                    regressions.push(PolicyDiffItem {
                        severity: "REVIEW",
                        category: category.into(),
                        detail: format!("{category} changed. Review required before activation."),
                    });
                }
            }

            let b_init = kernel.protocol_init_fast(&b.presets, &b.raw_rules)?;
            let h_init = kernel.protocol_init_fast(&h.presets, &h.raw_rules)?;
            let b_rules = b_init["rules"].as_array().cloned().unwrap_or_default();
            let h_rules = h_init["rules"].as_array().cloned().unwrap_or_default();
            let rdiff = diff_protocol_expanded_rules(&b_rules, &h_rules);
            regressions.extend(rdiff.regressions);
            hardenings.extend(rdiff.hardenings);
        }
    }

    Ok(PolicyDiffReport {
        regressions,
        hardenings,
    })
}

/// Monotonic security diff over runtime directives inside ```` ```agent-protocol ````
/// (`mode`, `safe_commands`, `test_commands`).
fn diff_protocol_directives(
    base: &ProtocolSpec,
    head: &ProtocolSpec,
    regressions: &mut Vec<PolicyDiffItem>,
    hardenings: &mut Vec<PolicyDiffItem>,
) {
    if !base.observe_mode && head.observe_mode {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "mode".to_string(),
            detail: "weakened agent-protocol mode from 'enforce' -> 'observe' (runtime blocks disabled!)"
                .to_string(),
        });
    } else if base.observe_mode && !head.observe_mode {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "mode".to_string(),
            detail: "hardened agent-protocol mode from 'observe' -> 'enforce'".to_string(),
        });
    }

    let base_sc: BTreeSet<&str> = base.safe_commands.iter().map(String::as_str).collect();
    let head_sc: BTreeSet<&str> = head.safe_commands.iter().map(String::as_str).collect();
    for added in head_sc.difference(&base_sc) {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "safe_commands".to_string(),
            detail: format!("added Safe-Exec allowlist prefix '{added}' (expands shell surface)"),
        });
    }
    for removed in base_sc.difference(&head_sc) {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "safe_commands".to_string(),
            detail: format!("removed Safe-Exec allowlist prefix '{removed}'"),
        });
    }

    let base_tc: BTreeSet<&str> = base.test_commands.iter().map(String::as_str).collect();
    let head_tc: BTreeSet<&str> = head.test_commands.iter().map(String::as_str).collect();
    for added in head_tc.difference(&base_tc) {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "test_commands".to_string(),
            detail: format!("added PostToolUse verified test command '{added}'"),
        });
    }
    if !base_tc.is_empty() && head_tc.is_empty() {
        regressions.push(PolicyDiffItem {
            severity: "REGRESSION",
            category: "test_commands".into(),
            detail: "removing the explicit test list re-enables default test runners and selectors"
                .into(),
        });
        return;
    }
    for removed in base_tc.difference(&head_tc) {
        hardenings.push(PolicyDiffItem {
            severity: "HARDENED",
            category: "test_commands".to_string(),
            detail: format!("removed PostToolUse verified test command '{removed}'"),
        });
    }
}

/// Semantic monotonic regression diff over Lean-expanded Universal Protocol rules.
pub fn diff_protocol_expanded_rules(
    base_rules: &[Value],
    head_rules: &[Value],
) -> PolicyDiffReport {
    let mut regressions = Vec::new();
    let mut hardenings = Vec::new();

    let mut bmap: BTreeMap<String, &Value> = BTreeMap::new();
    for r in base_rules {
        if let Some(id) = r["id"].as_str() {
            bmap.insert(id.to_string(), r);
        }
    }
    let mut hmap: BTreeMap<String, &Value> = BTreeMap::new();
    for r in head_rules {
        if let Some(id) = r["id"].as_str() {
            hmap.insert(id.to_string(), r);
        }
    }

    for (id, br) in &bmap {
        let bkind = br["kind"].as_str().unwrap_or("?");
        let Some(hr) = hmap.get(id) else {
            regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "protocol_rule".to_string(),
                detail: format!("removed formal protocol rule '{id}' [{bkind}]"),
            });
            continue;
        };
        let hkind = hr["kind"].as_str().unwrap_or("?");
        if bkind != hkind {
            regressions.push(PolicyDiffItem {
                severity: "REGRESSION",
                category: "protocol_rule".to_string(),
                detail: format!("changed rule '{id}' kind from '{bkind}' -> '{hkind}'"),
            });
            continue;
        }
        // Compare every other semantic field, including future additions. Never infer
        // monotonicity from an unchanged ID when predicates or bindings have moved.
        let mut keys = BTreeSet::new();
        for r in [br, hr] {
            if let Some(obj) = r.as_object() {
                keys.extend(obj.keys());
            }
        }
        for key in keys {
            if br[key] == hr[key]
                || matches!(key.as_str(), "id" | "message" | "kind")
                || (bkind == "limit" && matches!(key.as_str(), "maxCount" | "limitMode"))
                || (bkind == "requireSince"
                    && matches!(key.as_str(), "consumeOnce" | "validForSecs"))
                || (matches!(
                    (bkind, key.as_str()),
                    ("requireSince", "invalidatedBy") | ("forbidAfter", "clearedBy")
                ) && br[key].is_null() != hr[key].is_null())
                || (bkind == "obligate" && key == "bind" && hr[key].is_null())
            {
                continue;
            }
            if bkind == "deny" && key == "target" && br[key]["pred"] == hr[key]["pred"] {
                let names = |r: &Value| {
                    r["target"]["tools"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect::<BTreeSet<_>>()
                };
                let (old, new) = (names(br), names(hr));
                if old == new {
                    continue;
                }
                if new.is_empty() || (!old.is_empty() && new.is_superset(&old)) {
                    hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_deny".into(),
                        detail: format!("expanded deny '{id}' to {new:?}"),
                    });
                    continue;
                }
            }
            regressions.push(PolicyDiffItem {
                severity: "REVIEW",
                category: "protocol_semantics".into(),
                detail: format!(
                    "rule '{id}' changed {key}: {} -> {}. Review required.",
                    br[key], hr[key]
                ),
            });
        }
        match bkind {
            "limit" => {
                if br["limitMode"] != hr["limitMode"] {
                    regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_limit".to_string(),
                        detail: format!(
                            "changed limit '{id}' mode from {} -> {}",
                            br["limitMode"], hr["limitMode"]
                        ),
                    });
                }
                let bmax = br["maxCount"].as_u64().unwrap_or(0);
                let hmax = hr["maxCount"].as_u64().unwrap_or(0);
                if hmax > bmax {
                    regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_limit".to_string(),
                        detail: format!("raised limit '{id}' maxCount from {bmax} -> {hmax}"),
                    });
                } else if hmax < bmax {
                    hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_limit".to_string(),
                        detail: format!("tightened limit '{id}' maxCount from {bmax} -> {hmax}"),
                    });
                }
            }
            "requireSince" => {
                let b_once = br["consumeOnce"].as_bool().unwrap_or(false);
                let h_once = hr["consumeOnce"].as_bool().unwrap_or(false);
                if b_once && !h_once {
                    regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_rule".to_string(),
                        detail: format!("relaxed rule '{id}' consume_once from true -> false"),
                    });
                } else if !b_once && h_once {
                    hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_rule".to_string(),
                        detail: format!("hardened rule '{id}' consume_once (false -> true)"),
                    });
                }
                match (br["validForSecs"].as_u64(), hr["validForSecs"].as_u64()) {
                    (Some(bttl), None) => regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_ttl".to_string(),
                        detail: format!("removed TTL valid_for_secs={bttl} from rule '{id}'"),
                    }),
                    (Some(bttl), Some(httl)) if httl > bttl => regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_ttl".to_string(),
                        detail: format!(
                            "loosened rule '{id}' valid_for_secs from {bttl}s -> {httl}s"
                        ),
                    }),
                    (None, Some(httl)) => hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_ttl".to_string(),
                        detail: format!(
                            "added freshness TTL valid_for_secs={httl}s to rule '{id}'"
                        ),
                    }),
                    (Some(bttl), Some(httl)) if httl < bttl => hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_ttl".to_string(),
                        detail: format!(
                            "tightened rule '{id}' valid_for_secs from {bttl}s -> {httl}s"
                        ),
                    }),
                    _ => {}
                }
                if !br["invalidatedBy"].is_null() && hr["invalidatedBy"].is_null() {
                    regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_rule".to_string(),
                        detail: format!("removed invalidated_by guard from rule '{id}'"),
                    });
                } else if br["invalidatedBy"].is_null() && !hr["invalidatedBy"].is_null() {
                    hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_rule".to_string(),
                        detail: format!("added invalidated_by guard to rule '{id}'"),
                    });
                }
            }
            "forbidAfter" => {
                if br["clearedBy"].is_null() && !hr["clearedBy"].is_null() {
                    regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_rule".to_string(),
                        detail: format!("added cleared_by escape hatch to forbidAfter rule '{id}'"),
                    });
                } else if !br["clearedBy"].is_null() && hr["clearedBy"].is_null() {
                    hardenings.push(PolicyDiffItem {
                        severity: "HARDENED",
                        category: "protocol_rule".to_string(),
                        detail: format!(
                            "removed cleared_by from forbidAfter rule '{id}' (permanent taint)"
                        ),
                    });
                }
            }
            "obligate" => {
                if !br["bind"].is_null() && hr["bind"].is_null() {
                    regressions.push(PolicyDiffItem {
                        severity: "REGRESSION",
                        category: "protocol_obligate".to_string(),
                        detail: format!("weakened per-entity bound obligation '{id}' to unbound"),
                    });
                }
            }
            _ => {}
        }
    }

    for (id, hr) in &hmap {
        if !bmap.contains_key(id) {
            let hkind = hr["kind"].as_str().unwrap_or("?");
            hardenings.push(PolicyDiffItem {
                severity: "HARDENED",
                category: "protocol_rule".to_string(),
                detail: format!("added formal protocol rule '{id}' [{hkind}]"),
            });
        }
    }

    PolicyDiffReport {
        regressions,
        hardenings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_protocol_expanded_rules_diff_detects_regressions() {
        let base = vec![
            json!({"id": "browser/own-page", "kind": "requireSince", "consumeOnce": false, "validForSecs": null, "invalidatedBy": {"tools": ["close_page"]}}),
            json!({"id": "work/spend-limit", "kind": "limit", "maxCount": 10000}),
            json!({"id": "work/verifier-gate", "kind": "requireSince", "consumeOnce": true, "validForSecs": 300, "invalidatedBy": null}),
            json!({"id": "browser/close-own-pages", "kind": "obligate", "bind": {"targetArg": "pageId"}}),
        ];
        let head = vec![
            json!({"id": "browser/own-page", "kind": "requireSince", "consumeOnce": false, "validForSecs": null, "invalidatedBy": null}),
            json!({"id": "work/spend-limit", "kind": "limit", "maxCount": 50000}),
            json!({"id": "work/verifier-gate", "kind": "requireSince", "consumeOnce": false, "validForSecs": 900, "invalidatedBy": null}),
            json!({"id": "coding/test-before-stop", "kind": "obligate", "bind": null}),
        ];
        let diff = diff_protocol_expanded_rules(&base, &head);
        // Regressions: invalidatedBy removed (1), limit raised (1), consumeOnce false (1), TTL 300->900 (1), close-own-pages removed (1)
        assert_eq!(diff.regressions.len(), 5);
        // Hardening: coding/test-before-stop added (1)
        assert_eq!(diff.hardenings.len(), 1);
    }

    #[test]
    fn test_protocol_directive_diff_catches_mode_safe_and_test_regressions() {
        let w = Path::new("/tmp/ws");
        let base = crate::protocol::compile_protocol_md(
            "```agent-protocol\npresets: [coding/read-before-edit]\nmode: enforce\nsafe_commands: [\"cargo check\", \"cargo clippy\"]\ntest_commands: [\"cargo test\", \"make test\"]\n```\n",
            w,
            Path::new("base.md"),
        )
        .unwrap()
        .unwrap();
        let head = crate::protocol::compile_protocol_md(
            "```agent-protocol\npresets: [coding/read-before-edit]\nmode: observe\nsafe_commands: [\"cargo check\", \"make lint\"]\ntest_commands: [\"cargo test\", \"echo ok\"]\n```\n",
            w,
            Path::new("head.md"),
        )
        .unwrap()
        .unwrap();

        let mut regs = Vec::new();
        let mut hards = Vec::new();
        diff_protocol_directives(&base, &head, &mut regs, &mut hards);
        assert_eq!(regs.len(), 3); // mode observe + safe_commands make lint + test_commands echo ok
        assert!(regs.iter().any(|r| r.category == "mode"));
        assert!(
            regs.iter()
                .any(|r| r.category == "safe_commands" && r.detail.contains("make lint"))
        );
        assert!(
            regs.iter()
                .any(|r| r.category == "test_commands" && r.detail.contains("echo ok"))
        );
        assert_eq!(hards.len(), 2); // removed cargo clippy + removed make test

        // Reversing direction (hardening) reports 0 regressions and 3 hardenings!
        let mut regs2 = Vec::new();
        let mut hards2 = Vec::new();
        diff_protocol_directives(&head, &base, &mut regs2, &mut hards2);
        assert_eq!(regs2.len(), 2);
        assert_eq!(hards2.len(), 3);
        assert!(hards2.iter().any(|h| h.category == "mode"));
    }
}
