//! Finite cross-phase authority transfer graph checker matching
//! `AgentGuard.L1.Runtime.Topology` and `Mediation.Authority.check`.
use super::{Result, ensure, schema::decode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Layout {
    pub roots: Vec<u64>,
    pub transfers: Vec<[u64; 2]>,
    pub trusted: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub files: Layout,
    pub network: Layout,
    pub git: Layout,
    pub control: Layout,
    pub inherited: Layout,
    pub process: Layout,
    pub anchor: Layout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CheckOutcome {
    pub confined: bool,
    pub violation_path: Option<Vec<u64>>,
}

/// Exact reachability closure from `roots` over `transfers`.
/// Returns `confined = true` iff every reachable subject is listed in `trusted`.
pub(super) fn check_layout(layout: &Layout) -> CheckOutcome {
    let trusted: BTreeSet<u64> = layout.trusted.iter().copied().collect();
    let mut edges: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for &[from, to] in &layout.transfers {
        edges.entry(from).or_default().push(to);
    }
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    let mut queue: VecDeque<Vec<u64>> = VecDeque::new();
    for &root in &layout.roots {
        if !trusted.contains(&root) {
            return CheckOutcome {
                confined: false,
                violation_path: Some(vec![root]),
            };
        }
        if visited.insert(root) {
            queue.push_back(vec![root]);
        }
    }
    while let Some(path) = queue.pop_front() {
        let current = *path.last().expect("nonempty path");
        if let Some(nexts) = edges.get(&current) {
            for &next in nexts {
                if !trusted.contains(&next) {
                    let mut witness = path.clone();
                    witness.push(next);
                    return CheckOutcome {
                        confined: false,
                        violation_path: Some(witness),
                    };
                }
                if visited.insert(next) {
                    let mut extended = path.clone();
                    extended.push(next);
                    queue.push_back(extended);
                }
            }
        }
    }
    CheckOutcome {
        confined: true,
        violation_path: None,
    }
}

pub(super) fn verify_plan_bytes(bytes: &[u8]) -> Result<Value> {
    let plan: Plan = decode(bytes)?;
    let entries = [
        ("files", &plan.files),
        ("network", &plan.network),
        ("git", &plan.git),
        ("control", &plan.control),
        ("inherited", &plan.inherited),
        ("process", &plan.process),
        ("anchor", &plan.anchor),
    ];
    let mut report = serde_json::Map::new();
    let mut violations = serde_json::Map::new();
    let mut all_confined = true;
    for (name, layout) in entries {
        ensure(
            layout.roots.len() <= 128
                && layout.transfers.len() <= 1024
                && layout.trusted.len() <= 128,
            "oversized authority topology",
        )?;
        let outcome = check_layout(layout);
        report.insert(name.into(), json!(outcome.confined));
        if !outcome.confined {
            all_confined = false;
            violations.insert(name.into(), json!(outcome.violation_path));
        }
    }
    Ok(json!({
        "confined": all_confined,
        "report": report,
        "violations": violations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_union_catches_transitive_leak() {
        // Matches `Topology.snapshots_are_insufficient`:
        // phase 0: 0 -> 1 (confined to {0,1})
        // phase 1: 1 -> 2 (confined to {0,1} when taken alone from root 0)
        // union:   0 -> 1 -> 2 leaks to untrusted client 2.
        let phase0 = Layout {
            roots: vec![0],
            transfers: vec![[0, 1]],
            trusted: vec![0, 1],
        };
        let phase1 = Layout {
            roots: vec![0],
            transfers: vec![[1, 2]],
            trusted: vec![0, 1],
        };
        let union = Layout {
            roots: vec![0],
            transfers: vec![[0, 1], [1, 2]],
            trusted: vec![0, 1],
        };
        assert!(check_layout(&phase0).confined);
        assert!(check_layout(&phase1).confined);
        let leaked = check_layout(&union);
        assert!(!leaked.confined);
        assert_eq!(leaked.violation_path, Some(vec![0, 1, 2]));
    }

    #[test]
    fn verify_plan_rejects_unknown_fields_and_untrusted_root() {
        let ok_layout = json!({"roots":[0],"transfers":[[0,1]],"trusted":[0,1]});
        let good = json!({
            "files": ok_layout,
            "network": ok_layout,
            "git": ok_layout,
            "control": ok_layout,
            "inherited": ok_layout,
            "process": ok_layout,
            "anchor": ok_layout,
        });
        let out = verify_plan_bytes(&serde_json::to_vec(&good).unwrap()).unwrap();
        assert_eq!(out["confined"], json!(true));

        let mut bad = good.clone();
        bad["files"] = json!({"roots":[2],"transfers":[],"trusted":[0,1]});
        let out = verify_plan_bytes(&serde_json::to_vec(&bad).unwrap()).unwrap();
        assert_eq!(out["confined"], json!(false));
        assert_eq!(out["violations"]["files"], json!([2]));

        let mut extra = good;
        extra["extra"] = json!(true);
        assert!(verify_plan_bytes(&serde_json::to_vec(&extra).unwrap()).is_err());
    }
}
