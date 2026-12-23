use crate::canonicalizer::{canonicalize_path, PolicyConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Report produced when compiling `AGENTS.md` into a Lean 4 `PolicyConfig`.
#[derive(Debug, Clone)]
pub struct CompiledAgentsPolicy {
    pub policy: PolicyConfig,
    pub block_count: usize,
    pub source_file: String,
    pub auto_protected_agents_md: bool,
}

#[derive(Debug, Default)]
struct RawBlockAccumulator {
    block_count: usize,
    protect_paths: Vec<(usize, String)>,
    secret_names: Vec<String>,
    protected_branches: Vec<String>,
    allowed_hosts: Vec<String>,
    has_secret_names: bool,
    has_protected_branches: bool,
    has_allowed_hosts: bool,
    scalars: BTreeMap<String, (usize, String)>,
}

/// Discover `AGENTS.md` in `workspace` (if present) or load an explicit path,
/// compiling all fenced ```` ```agent-guard ```` / ```` ```lean-guard ```` blocks
/// into a strict canonical `PolicyConfig`.
pub fn load_policy_for_workspace(
    workspace: &Path,
    explicit_agents_md: Option<&Path>,
) -> Result<CompiledAgentsPolicy, String> {
    let target = match explicit_agents_md {
        Some(p) => {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                workspace.join(p)
            }
        }
        None => {
            let candidate = workspace.join("AGENTS.md");
            if candidate.exists() {
                candidate
            } else {
                return Ok(CompiledAgentsPolicy {
                    policy: PolicyConfig::default_for_workspace(workspace)?,
                    block_count: 0,
                    source_file: "<default policy (no AGENTS.md found)>".to_string(),
                    auto_protected_agents_md: false,
                });
            }
        }
    };

    let content = std::fs::read_to_string(&target)
        .map_err(|e| format!("failed to read AGENTS.md '{}': {e}", target.display()))?;

    compile_agents_md_str(&content, workspace, Some(&target), explicit_agents_md.is_some())
}

/// Pure fail-closed compiler from `AGENTS.md` Markdown text to `PolicyConfig`.
///
/// Security guarantees of this parser:
/// 1. Unknown keys are rejected with a hard error (never silently ignore typos like `protect_path`).
/// 2. Conflicting scalar rules across multiple blocks are rejected fail-closed.
/// 3. Unclosed ```` ```agent-guard ```` fences are rejected fail-closed.
/// 4. If a concrete `agents_md_path` is provided, the policy file itself is automatically added
///    to `protected_paths` so a prompt-injected agent cannot edit `AGENTS.md` to weaken its rules.
pub fn compile_agents_md_str(
    markdown: &str,
    workspace: &Path,
    agents_md_path: Option<&Path>,
    require_at_least_one_block: bool,
) -> Result<CompiledAgentsPolicy, String> {
    let blocks = extract_guard_blocks(markdown)?;
    if blocks.is_empty() {
        if require_at_least_one_block {
            return Err(
                "no ```agent-guard or ```lean-guard block found in AGENTS.md (fail-closed)"
                    .to_string(),
            );
        }
        let mut policy = PolicyConfig::default_for_workspace(workspace)?;
        let auto_prot = maybe_auto_protect(&mut policy, workspace, agents_md_path)?;
        return Ok(CompiledAgentsPolicy {
            policy,
            block_count: 0,
            source_file: agents_md_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<memory>".to_string()),
            auto_protected_agents_md: auto_prot,
        });
    }

    let mut acc = RawBlockAccumulator::default();
    for (start_line, body) in &blocks {
        acc.block_count += 1;
        parse_block(body, *start_line, &mut acc)?;
    }

    let inherit_defaults = match acc.scalars.get("inherit_defaults") {
        Some((ln, v)) => parse_bool(v, *ln, "inherit_defaults")?,
        None => true,
    };

    let mut policy = if inherit_defaults {
        PolicyConfig::default_for_workspace(workspace)?
    } else {
        PolicyConfig {
            workspace_root: canonicalize_path(workspace, workspace)?,
            secret_names: Vec::new(),
            protected_paths: Vec::new(),
            protected_branches: Vec::new(),
            allowed_hosts: Vec::new(),
            require_tests_before_push: true,
            require_read_before_write: false,
            max_steps: 100,
        }
    };

    // Merge list fields deterministically (deduplicated).
    if acc.has_secret_names {
        if inherit_defaults {
            merge_unique(&mut policy.secret_names, acc.secret_names);
        } else {
            policy.secret_names = dedup_preserve(acc.secret_names);
        }
    }
    if acc.has_protected_branches {
        if inherit_defaults {
            merge_unique(&mut policy.protected_branches, acc.protected_branches);
        } else {
            policy.protected_branches = dedup_preserve(acc.protected_branches);
        }
    }
    if acc.has_allowed_hosts {
        let mut cleaned = Vec::new();
        for host in acc.allowed_hosts {
            let h = validate_host_entry(&host)?;
            cleaned.push(h);
        }
        // Explicitly declaring allowed_hosts replaces defaults so AGENTS.md controls exact egress!
        policy.allowed_hosts = dedup_preserve(cleaned);
    }

    // Canonicalize every protect_paths entry relative to workspace.
    for (ln, raw_p) in acc.protect_paths {
        let trimmed = raw_p.trim();
        if trimmed.is_empty() {
            return Err(format!("line {ln}: empty entry in protect_paths"));
        }
        let canon = canonicalize_path(Path::new(trimmed), workspace)
            .map_err(|e| format!("line {ln}: invalid protect_paths entry '{trimmed}': {e}"))?;
        if !policy.protected_paths.contains(&canon) {
            policy.protected_paths.push(canon);
        }
    }

    // Apply scalar overrides.
    if let Some((ln, v)) = acc.scalars.get("require_tests_before_push") {
        policy.require_tests_before_push = parse_bool(v, *ln, "require_tests_before_push")?;
    }
    if let Some((ln, v)) = acc.scalars.get("require_read_before_write") {
        policy.require_read_before_write = parse_bool(v, *ln, "require_read_before_write")?;
    }
    if let Some((ln, v)) = acc.scalars.get("max_steps") {
        policy.max_steps = v
            .parse::<u64>()
            .map_err(|_| format!("line {ln}: invalid integer '{v}' for max_steps"))?;
    }

    // Self-protect AGENTS.md so the agent cannot weaken its own contract at runtime.
    let auto_prot = maybe_auto_protect(&mut policy, workspace, agents_md_path)?;

    Ok(CompiledAgentsPolicy {
        policy,
        block_count: acc.block_count,
        source_file: agents_md_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<memory>".to_string()),
        auto_protected_agents_md: auto_prot,
    })
}

fn maybe_auto_protect(
    policy: &mut PolicyConfig,
    workspace: &Path,
    agents_md_path: Option<&Path>,
) -> Result<bool, String> {
    let Some(p) = agents_md_path else {
        return Ok(false);
    };
    let canon = canonicalize_path(p, workspace)?;
    if !policy.protected_paths.contains(&canon) {
        policy.protected_paths.push(canon);
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Extract all fenced ```` ```agent-guard ```` or ```` ```lean-guard ```` blocks with 1-based start line.
fn extract_guard_blocks(markdown: &str) -> Result<Vec<(usize, String)>, String> {
    let mut blocks = Vec::new();
    let mut in_guard_block = false;
    let mut in_other_fence = false;
    let mut block_start_line = 0usize;
    let mut current = String::new();

    for (idx, line) in markdown.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        if in_guard_block {
            if trimmed == "```" {
                blocks.push((block_start_line, std::mem::take(&mut current)));
                in_guard_block = false;
            } else {
                current.push_str(line);
                current.push('\n');
            }
            continue;
        }

        if in_other_fence {
            if trimmed.starts_with("```") {
                in_other_fence = false;
            }
            continue;
        }

        if let Some(info) = trimmed.strip_prefix("```") {
            let lang = info.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            if lang == "agent-guard" || lang == "lean-guard" {
                in_guard_block = true;
                block_start_line = line_no + 1;
                current.clear();
            } else {
                in_other_fence = true;
            }
        }
    }

    if in_guard_block {
        return Err(format!(
            "line {}: unclosed ```agent-guard fenced block (fail-closed)",
            block_start_line.saturating_sub(1)
        ));
    }

    Ok(blocks)
}

fn parse_block(body: &str, start_line: usize, acc: &mut RawBlockAccumulator) -> Result<(), String> {
    let mut active_list_key: Option<String> = None;

    for (offset, raw_line) in body.lines().enumerate() {
        let line_no = start_line + offset;
        let stripped = strip_inline_comment(raw_line);
        let trimmed = stripped.trim();

        if trimmed.is_empty() {
            continue;
        }

        // List item continuation: `- value`
        if let Some(item_raw) = trimmed.strip_prefix('-') {
            let Some(ref key) = active_list_key else {
                return Err(format!(
                    "line {line_no}: unexpected list item '{trimmed}' without a preceding list key"
                ));
            };
            let item = unquote(item_raw.trim())?;
            if item.is_empty() {
                return Err(format!("line {line_no}: empty list item under '{key}'"));
            }
            push_list_item(acc, key, line_no, item)?;
            continue;
        }

        // Key-value entry: `key: value` or `key:` (followed by `- item` lines)
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            return Err(format!(
                "line {line_no}: syntax error '{trimmed}', expected 'key: value'"
            ));
        };
        let key = k_raw.trim();
        let val = v_raw.trim();

        match key {
            "protect_paths" | "secret_names" | "protected_branches" | "allowed_hosts" => {
                mark_list_key_present(acc, key);
                if val.is_empty() {
                    active_list_key = Some(key.to_string());
                } else if val.starts_with('[') && val.ends_with(']') {
                    active_list_key = None;
                    let inner = &val[1..val.len() - 1];
                    for part in inner.split(',') {
                        let p = part.trim();
                        if p.is_empty() {
                            continue;
                        }
                        let item = unquote(p)?;
                        push_list_item(acc, key, line_no, item)?;
                    }
                } else {
                    return Err(format!(
                        "line {line_no}: list key '{key}' must be followed by indented '- item' lines or inline '[a, b]'"
                    ));
                }
            }
            "require_tests_before_push"
            | "require_read_before_write"
            | "max_steps"
            | "inherit_defaults" => {
                active_list_key = None;
                if val.is_empty() {
                    return Err(format!("line {line_no}: missing value for scalar key '{key}'"));
                }
                let cleaned = unquote(val)?;
                // Fail-closed on conflicting scalar values across blocks!
                if let Some((prev_ln, prev_val)) = acc.scalars.get(key) {
                    if prev_val != &cleaned {
                        return Err(format!(
                            "policy conflict on '{key}': line {prev_ln} sets '{prev_val}', but line {line_no} sets '{cleaned}' (fail-closed)"
                        ));
                    }
                } else {
                    acc.scalars.insert(key.to_string(), (line_no, cleaned));
                }
            }
            unknown => {
                return Err(format!(
                    "line {line_no}: unknown AGENTS.md rule key '{unknown}' rejected (fail-closed). \
                     Valid keys: protect_paths, secret_names, protected_branches, allowed_hosts, \
                     require_tests_before_push, require_read_before_write, max_steps, inherit_defaults"
                ));
            }
        }
    }

    Ok(())
}

fn mark_list_key_present(acc: &mut RawBlockAccumulator, key: &str) {
    match key {
        "secret_names" => acc.has_secret_names = true,
        "protected_branches" => acc.has_protected_branches = true,
        "allowed_hosts" => acc.has_allowed_hosts = true,
        _ => {}
    }
}

fn push_list_item(
    acc: &mut RawBlockAccumulator,
    key: &str,
    line_no: usize,
    item: String,
) -> Result<(), String> {
    match key {
        "protect_paths" => acc.protect_paths.push((line_no, item)),
        "secret_names" => acc.secret_names.push(item),
        "protected_branches" => acc.protected_branches.push(item),
        "allowed_hosts" => acc.allowed_hosts.push(item),
        _ => return Err(format!("line {line_no}: internal error for key '{key}'")),
    }
    Ok(())
}

fn strip_inline_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_single = false;
    let mut in_double = false;
    for ch in line.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                out.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                out.push(ch);
            }
            '#' if !in_single && !in_double => break,
            _ => out.push(ch),
        }
    }
    out
}

fn unquote(s: &str) -> Result<String, String> {
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        Ok(s[1..s.len() - 1].to_string())
    } else if s.starts_with('"') || s.starts_with('\'') {
        Err(format!("unclosed quote in '{s}'"))
    } else {
        Ok(s.to_string())
    }
}

fn parse_bool(val: &str, line_no: usize, key: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!(
            "line {line_no}: expected 'true' or 'false' for '{key}', got '{val}'"
        )),
    }
}

fn validate_host_entry(raw: &str) -> Result<String, String> {
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty()
        || h.contains('/')
        || h.contains('@')
        || h.contains(':')
        || h.chars().any(|c| c.is_whitespace())
    {
        return Err(format!(
            "invalid allowed_hosts entry '{raw}': provide bare lowercase hostnames like 'api.github.com'"
        ));
    }
    Ok(h)
}

fn merge_unique(target: &mut Vec<String>, extra: Vec<String>) {
    let mut seen: BTreeSet<String> = target.iter().cloned().collect();
    for item in extra {
        if seen.insert(item.clone()) {
            target.push(item);
        }
    }
}

fn dedup_preserve(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_multi_block_agents_md() {
        let md = r#"
# Project AGENTS.md

Follow engineering discipline!

```rust
// normal code block must be ignored
fn main() {}
```

```agent-guard
# Immutable files
protect_paths:
  - migrations
  - Cargo.lock
require_read_before_write: true
require_tests_before_push: true
allowed_hosts: [api.github.com, docs.rs]
max_steps: 42
```

More prose...

```lean-guard
protect_paths:
  - .github/workflows
secret_names:
  - .env.staging
protected_branches: [release]
```
"#;
        let ws = Path::new("/tmp");
        let compiled = compile_agents_md_str(md, ws, None, true).unwrap();
        assert_eq!(compiled.block_count, 2);
        assert!(compiled.policy.require_read_before_write);
        assert!(compiled.policy.require_tests_before_push);
        assert_eq!(compiled.policy.max_steps, 42);
        assert_eq!(
            compiled.policy.allowed_hosts,
            vec!["api.github.com".to_string(), "docs.rs".to_string()]
        );
        assert!(compiled.policy.secret_names.contains(&".env.staging".to_string()));
        assert!(compiled.policy.protected_branches.contains(&"release".to_string()));
        assert_eq!(compiled.policy.protected_paths.len(), 3);
    }

    #[test]
    fn test_unknown_key_rejected_fail_closed() {
        let md = "```agent-guard\nprotect_path:\n  - Cargo.lock\n```\n";
        let err = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("unknown AGENTS.md rule key 'protect_path'"));
    }

    #[test]
    fn test_conflicting_scalar_rules_rejected_fail_closed() {
        let md = r#"
```agent-guard
require_tests_before_push: true
```
```agent-guard
require_tests_before_push: false
```
"#;
        let err = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("policy conflict on 'require_tests_before_push'"));
    }

    #[test]
    fn test_unclosed_fence_rejected_fail_closed() {
        let md = "```agent-guard\nmax_steps: 10\n";
        let err = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("unclosed"));
    }
}
