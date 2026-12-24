use crate::canonicalizer::{
    canonicalize_path, ActionQuotaSpec, CustomRuleSpec, PolicyConfig, PrerequisiteSpec,
    RuleConditionSpec, ToolCapabilityRule,
};
use crate::daemon::runtime_base_dir;
use crate::safe_exec::validate_safe_command_prefix;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// User-wide global baseline policy path (`~/.agent-guard/global.md` or `$AGENT_GUARD_HOME/global.md`).
pub fn default_global_policy_path() -> PathBuf {
    runtime_base_dir().join("global.md")
}

/// Report produced when compiling `AGENTS.md` into a Lean 4 `PolicyConfig` + active Layer-3 plugins.
#[derive(Debug, Clone)]
pub struct CompiledAgentsPolicy {
    pub policy: PolicyConfig,
    pub plugins: Vec<String>,
    pub safe_commands: Vec<String>,
    pub test_commands: Vec<String>,
    pub enforce_mode: String,
    pub has_explicit_mode: bool,
    pub tool_capabilities: Vec<ToolCapabilityRule>,
    pub block_count: usize,
    pub source_file: String,
    pub global_source: Option<String>,
    pub auto_protected_agents_md: bool,
}

#[derive(Debug, Default)]
struct RawRuleDraft {
    start_line: usize,
    id: Option<String>,
    effect: Option<String>,
    message: Option<String>,
    hint: Option<String>,
    has_when: bool,
    action: Option<String>,
    path_prefix: Option<(usize, String)>,
    path_ext: Option<String>,
    branch: Option<String>,
    branch_prefix: Option<String>,
    force_push: Option<bool>,
    host: Option<String>,
    http_method: Option<String>,
    table: Option<String>,
    table_prefix: Option<String>,
    sql_destructive: Option<bool>,
    state_tainted: Option<bool>,
    state_tests_passed: Option<bool>,
    min_step_count: Option<u64>,
}

#[derive(Debug, Default)]
struct RawBlockAccumulator {
    block_count: usize,
    extends: Vec<String>,
    use_plugins: Vec<String>,
    plugins: Vec<String>,
    safe_commands: Vec<(usize, String)>,
    test_commands: Vec<(usize, String)>,
    tool_capabilities: Vec<(usize, String)>,
    action_quotas: Vec<(usize, String)>,
    prerequisites: Vec<(usize, String)>,
    test_exempt_exts: Vec<String>,
    protect_paths: Vec<(usize, String)>,
    lock_scopes: Vec<(usize, String)>,
    secret_names: Vec<String>,
    protected_branches: Vec<String>,
    allowed_hosts: Vec<String>,
    has_secret_names: bool,
    has_protected_branches: bool,
    has_allowed_hosts: bool,
    scalars: BTreeMap<String, (usize, String)>,
    rules: Vec<RawRuleDraft>,
}

/// Discover `AGENTS.md` in `workspace` (if present) or load an explicit path,
/// compiling all fenced ```` ```agent-guard ```` / ```` ```lean-guard ```` blocks
/// into a strict canonical `PolicyConfig`.
///
/// When `explicit_agents_md` is `None` (normal workspace usage), also checks for a user-wide
/// global baseline at `~/.agent-guard/global.md` (unless `AGENT_GUARD_NO_GLOBAL=1`):
/// - If no project `AGENTS.md` (or no rule blocks) exists, applies `global.md` automatically.
/// - If both exist, layers project rules on top of `global.md` monotonically (global protections,
///   secrets, branches, custom rules, and tighter caps are preserved and cannot be silently dropped).
pub fn load_policy_for_workspace(
    workspace: &Path,
    explicit_agents_md: Option<&Path>,
) -> Result<CompiledAgentsPolicy, String> {
    if let Some(p) = explicit_agents_md {
        let target = if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace.join(p)
        };
        let content = std::fs::read_to_string(&target)
            .map_err(|e| format!("failed to read AGENTS.md '{}': {e}", target.display()))?;
        return compile_agents_md_str(&content, workspace, Some(&target), true);
    }

    let disable_global = std::env::var("AGENT_GUARD_NO_GLOBAL")
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);
    let global_path = default_global_policy_path();
    let global_compiled: Option<CompiledAgentsPolicy> = if !disable_global && global_path.exists() {
        let raw = std::fs::read_to_string(&global_path).map_err(|e| {
            format!(
                "failed to read global policy '{}': {e}",
                global_path.display()
            )
        })?;
        let c = compile_agents_md_str(&raw, workspace, Some(&global_path), false)?;
        if c.block_count > 0 {
            Some(c)
        } else {
            None
        }
    } else {
        None
    };

    let project_path = workspace.join("AGENTS.md");
    let project_compiled: Option<CompiledAgentsPolicy> = if project_path.exists() {
        let raw = std::fs::read_to_string(&project_path)
            .map_err(|e| format!("failed to read AGENTS.md '{}': {e}", project_path.display()))?;
        Some(compile_agents_md_str(&raw, workspace, Some(&project_path), false)?)
    } else {
        None
    };

    match (global_compiled, project_compiled) {
        (None, None) => Ok(CompiledAgentsPolicy {
            policy: PolicyConfig::default_for_workspace(workspace)?,
            plugins: vec![],
            safe_commands: vec![],
            test_commands: vec![],
            enforce_mode: "enforce".to_string(),
            has_explicit_mode: false,
            tool_capabilities: vec![],
            block_count: 0,
            source_file: "<default policy (no AGENTS.md or global.md found)>".to_string(),
            global_source: None,
            auto_protected_agents_md: false,
        }),
        (None, Some(proj)) => Ok(proj),
        (Some(mut glob), None) => {
            let gsrc = glob.source_file.clone();
            glob.source_file = format!("<global: {gsrc}>");
            glob.global_source = Some(gsrc);
            Ok(glob)
        }
        (Some(mut glob), Some(proj)) if proj.block_count == 0 => {
            let _ = maybe_auto_protect(&mut glob.policy, workspace, Some(&project_path))?;
            let gsrc = glob.source_file.clone();
            glob.source_file = format!("<global: {gsrc}>");
            glob.global_source = Some(gsrc);
            Ok(glob)
        }
        (Some(glob), Some(proj)) => Ok(merge_global_and_project(glob, proj)),
    }
}

fn min_positive_cap(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a.filter(|&x| x > 0), b.filter(|&x| x > 0)) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn or_opt_bool(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    }
}

fn expand_preset_to_atomic_plugins(preset: &str) -> Vec<String> {
    let base = preset.split('@').next().unwrap_or(preset);
    match base {
        "core/sandbox" => vec![
            "guard/fail-closed-unknown".into(),
            "guard/workspace-sandbox".into(),
            "guard/step-budget".into(),
        ],
        "core/anti-exfiltration" => vec![
            "guard/protect-paths".into(),
            "net/secret-taint".into(),
            "net/host-allowlist".into(),
        ],
        "coding/strict" => vec!["bundle/coding-strict".into()],
        "db/readonly" => vec!["db/readonly".into()],
        "ops/high-assurance" => vec!["bundle/coding-strict".into()],
        _ => vec![],
    }
}

/// Monotonically layers a project `AGENTS.md` policy on top of a user-wide `global.md` baseline:
/// global secrets, immutable paths, protected branches, custom rules, plugins, and stricter caps
/// are always preserved so a project policy cannot silently drop personal safety baselines.
pub fn merge_global_and_project(
    global: CompiledAgentsPolicy,
    mut proj: CompiledAgentsPolicy,
) -> CompiledAgentsPolicy {
    let gsrc = global.source_file.clone();

    // Unions for protective sets
    merge_unique(&mut proj.policy.secret_names, global.policy.secret_names);
    for p in global.policy.protected_paths {
        if !proj.policy.protected_paths.contains(&p) {
            proj.policy.protected_paths.push(p);
        }
    }
    merge_unique(&mut proj.policy.protected_branches, global.policy.protected_branches);
    merge_unique(&mut proj.policy.test_exempt_exts, global.policy.test_exempt_exts);

    // Combine extends / microkernel use_plugins monotonically even when global uses `extends:`
    // and project uses `use:` (prevents silently dropping global safety baselines!).
    if !proj.policy.use_plugins.is_empty() && !global.policy.use_plugins.is_empty() {
        let mut combined = global.policy.use_plugins;
        merge_unique(&mut combined, proj.policy.use_plugins);
        proj.policy.use_plugins = combined;
    } else if !proj.policy.use_plugins.is_empty() && !global.policy.extends.is_empty() {
        let mut expanded: Vec<String> = Vec::new();
        for ext in &global.policy.extends {
            merge_unique(&mut expanded, expand_preset_to_atomic_plugins(ext));
        }
        merge_unique(&mut expanded, proj.policy.use_plugins);
        proj.policy.use_plugins = expanded;
    } else if proj.policy.use_plugins.is_empty() && proj.policy.extends.is_empty() {
        proj.policy.extends = global.policy.extends;
        proj.policy.use_plugins = global.policy.use_plugins;
    } else if !proj.policy.extends.is_empty() && !global.policy.extends.is_empty() {
        let mut combined = global.policy.extends;
        merge_unique(&mut combined, proj.policy.extends);
        proj.policy.extends = combined;
    } else if !proj.policy.extends.is_empty() && !global.policy.use_plugins.is_empty() {
        let mut expanded: Vec<String> = global.policy.use_plugins;
        for ext in &proj.policy.extends {
            merge_unique(&mut expanded, expand_preset_to_atomic_plugins(ext));
        }
        proj.policy.use_plugins = expanded;
    }

    // Strictest positive caps & boolean safety gates
    proj.policy.max_steps = min_positive_cap(global.policy.max_steps, proj.policy.max_steps);
    proj.policy.max_modified_files = min_positive_cap(
        global.policy.max_modified_files,
        proj.policy.max_modified_files,
    );
    proj.policy.max_consecutive_same_file_writes = min_positive_cap(
        global.policy.max_consecutive_same_file_writes,
        proj.policy.max_consecutive_same_file_writes,
    );
    proj.policy.require_read_before_write = or_opt_bool(
        global.policy.require_read_before_write,
        proj.policy.require_read_before_write,
    );
    proj.policy.require_tests_before_push = or_opt_bool(
        global.policy.require_tests_before_push,
        proj.policy.require_tests_before_push,
    );

    // If the merged policy inherits official presets via `extends:`, never pass looser project defaults
    // (`false` booleans or higher numeric caps) that would collide with preset monotonic hardening;
    // clamp strictly down to the extended preset's guarantees instead!
    if !proj.policy.extends.is_empty() {
        if proj.policy.require_read_before_write == Some(false) {
            proj.policy.require_read_before_write = None;
        }
        if proj.policy.require_tests_before_push == Some(false) {
            proj.policy.require_tests_before_push = None;
        }
        let preset_step_cap: u64 = if proj.policy.extends.iter().any(|e| e.starts_with("ops/high-assurance")) {
            30
        } else {
            100
        };
        if let Some(n) = proj.policy.max_steps {
            if n > preset_step_cap {
                proj.policy.max_steps = Some(preset_step_cap);
            }
        }
        let preset_mod_cap: Option<u64> = if proj.policy.extends.iter().any(|e| e.starts_with("ops/high-assurance")) {
            Some(5)
        } else if proj.policy.extends.iter().any(|e| e.starts_with("coding/strict")) {
            Some(25)
        } else {
            None
        };
        if let (Some(cap), Some(n)) = (preset_mod_cap, proj.policy.max_modified_files) {
            if n > cap {
                proj.policy.max_modified_files = Some(cap);
            }
        }
        let preset_loop_cap: Option<u64> = if proj.policy.extends.iter().any(|e| e.starts_with("ops/high-assurance")) {
            Some(3)
        } else if proj.policy.extends.iter().any(|e| e.starts_with("coding/strict")) {
            Some(6)
        } else {
            None
        };
        if let (Some(cap), Some(n)) = (preset_loop_cap, proj.policy.max_consecutive_same_file_writes) {
            if n > cap {
                proj.policy.max_consecutive_same_file_writes = Some(cap);
            }
        }
    }

    if proj.policy.initial_phase.is_none() {
        proj.policy.initial_phase = global.policy.initial_phase;
    }
    if proj.policy.initial_locked_scopes.is_empty() {
        proj.policy.initial_locked_scopes = global.policy.initial_locked_scopes;
    }
    if proj.policy.allowed_hosts.is_empty() {
        proj.policy.allowed_hosts = global.policy.allowed_hosts;
    }

    // Preserve global custom rules ahead of project rules (global rules cannot be shadowed!)
    let mut merged_rules = global.policy.custom_rules;
    let existing_ids: BTreeSet<String> = merged_rules.iter().map(|r| r.id.clone()).collect();
    for r in proj.policy.custom_rules {
        if !existing_ids.contains(&r.id) {
            merged_rules.push(r);
        }
    }
    proj.policy.custom_rules = merged_rules;

    // Preserve global quotas & prerequisites
    let existing_q: BTreeSet<String> = proj.policy.action_quotas.iter().map(|q| q.id.clone()).collect();
    for q in global.policy.action_quotas {
        if !existing_q.contains(&q.id) {
            proj.policy.action_quotas.push(q);
        }
    }
    let existing_pr: BTreeSet<String> = proj.policy.prerequisites.iter().map(|p| p.id.clone()).collect();
    for p in global.policy.prerequisites {
        if !existing_pr.contains(&p.id) {
            proj.policy.prerequisites.push(p);
        }
    }

    merge_unique(&mut proj.plugins, global.plugins);
    merge_unique(&mut proj.safe_commands, global.safe_commands);
    merge_unique(&mut proj.test_commands, global.test_commands);
    for tc in global.tool_capabilities {
        if !proj
            .tool_capabilities
            .iter()
            .any(|existing| existing.pattern == tc.pattern)
        {
            proj.tool_capabilities.push(tc);
        }
    }

    if !proj.has_explicit_mode {
        proj.enforce_mode = global.enforce_mode;
    }
    proj.block_count += global.block_count;
    proj.source_file = format!("{} (+ global: {gsrc})", proj.source_file);
    proj.global_source = Some(gsrc);
    proj
}

/// Pure fail-closed compiler from `AGENTS.md` Markdown text to `PolicyConfig`.
///
/// Security guarantees of this parser:
/// 1. Unknown top-level keys, rule keys, or `when:` condition keys are rejected fail-closed.
/// 2. Conflicting scalar rules across multiple blocks are rejected fail-closed.
/// 3. Duplicate custom rule IDs and unclosed fences are rejected fail-closed.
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
            plugins: vec![],
            safe_commands: vec![],
            test_commands: vec![],
            enforce_mode: "enforce".to_string(),
            has_explicit_mode: false,
            tool_capabilities: vec![],
            block_count: 0,
            source_file: agents_md_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<memory>".to_string()),
            global_source: None,
            auto_protected_agents_md: auto_prot,
        });
    }

    let mut acc = RawBlockAccumulator::default();
    for (start_line, body) in &blocks {
        acc.block_count += 1;
        parse_block(body, *start_line, &mut acc)?;
    }

    let extends = dedup_preserve(acc.extends);
    let use_plugins = dedup_preserve(acc.use_plugins);
    let plugins = dedup_preserve(acc.plugins);
    let test_exempt_exts = dedup_preserve(acc.test_exempt_exts);

    let mut policy = if !extends.is_empty() {
        // When extending official presets, leave unspecified scalars as `None` so the Lean 4
        // kernel resolves presets monotonically and rejects any explicit weakening!
        PolicyConfig {
            workspace_root: canonicalize_path(workspace, workspace)?,
            extends,
            secret_names: Vec::new(),
            protected_paths: Vec::new(),
            protected_branches: Vec::new(),
            allowed_hosts: Vec::new(),
            require_tests_before_push: None,
            require_read_before_write: None,
            max_steps: None,
            max_modified_files: None,
            max_consecutive_same_file_writes: None,
            initial_phase: None,
            initial_locked_scopes: Vec::new(),
            use_plugins,
            test_exempt_exts,
            action_quotas: Vec::new(),
            prerequisites: Vec::new(),
            custom_rules: Vec::new(),
        }
    } else if !use_plugins.is_empty() {
        // Pure Zero-Opinion Microkernel Mode: ONLY activate explicitly requested atomic plugins!
        // Populate ergonomic defaults ONLY for parameters of plugins the user actually chose.
        let needs_secrets = use_plugins.iter().any(|p| {
            matches!(
                p.as_str(),
                "net/secret-taint" | "bundle/coding-practical" | "bundle/coding-strict"
            )
        });
        let needs_branches = use_plugins.iter().any(|p| {
            matches!(
                p.as_str(),
                "coding/test-before-push" | "bundle/coding-practical" | "bundle/coding-strict"
            )
        });
        let default_pol = PolicyConfig::default_for_workspace(workspace)?;
        PolicyConfig {
            workspace_root: default_pol.workspace_root,
            extends: Vec::new(),
            secret_names: if needs_secrets {
                default_pol.secret_names
            } else {
                Vec::new()
            },
            protected_paths: Vec::new(),
            protected_branches: if needs_branches {
                default_pol.protected_branches
            } else {
                Vec::new()
            },
            allowed_hosts: Vec::new(),
            require_tests_before_push: Some(needs_branches),
            require_read_before_write: Some(false),
            max_steps: Some(100),
            max_modified_files: None,
            max_consecutive_same_file_writes: None,
            initial_phase: None,
            initial_locked_scopes: Vec::new(),
            use_plugins,
            test_exempt_exts,
            action_quotas: Vec::new(),
            prerequisites: Vec::new(),
            custom_rules: Vec::new(),
        }
    } else {
        let inherit_defaults = match acc.scalars.get("inherit_defaults") {
            Some((ln, v)) => parse_bool(v, *ln, "inherit_defaults")?,
            None => true,
        };
        if inherit_defaults {
            let mut p = PolicyConfig::default_for_workspace(workspace)?;
            p.test_exempt_exts = test_exempt_exts;
            p
        } else {
            PolicyConfig {
                workspace_root: canonicalize_path(workspace, workspace)?,
                extends: Vec::new(),
                secret_names: Vec::new(),
                protected_paths: Vec::new(),
                protected_branches: Vec::new(),
                allowed_hosts: Vec::new(),
                require_tests_before_push: Some(true),
                require_read_before_write: Some(false),
                max_steps: Some(100),
                max_modified_files: None,
                max_consecutive_same_file_writes: None,
                initial_phase: None,
                initial_locked_scopes: Vec::new(),
                use_plugins: Vec::new(),
                test_exempt_exts,
                action_quotas: Vec::new(),
                prerequisites: Vec::new(),
                custom_rules: Vec::new(),
            }
        }
    };

    let use_extends = !policy.extends.is_empty();
    let use_micro = !policy.use_plugins.is_empty();
    let inherit_defaults = match acc.scalars.get("inherit_defaults") {
        Some((ln, v)) => parse_bool(v, *ln, "inherit_defaults")?,
        None => !use_extends && !use_micro,
    };

    if acc.has_secret_names {
        if !use_extends && inherit_defaults {
            merge_unique(&mut policy.secret_names, acc.secret_names);
        } else {
            policy.secret_names = dedup_preserve(acc.secret_names);
        }
    }
    if acc.has_protected_branches {
        if !use_extends && inherit_defaults {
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
        policy.allowed_hosts = dedup_preserve(cleaned);
    }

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

    for (ln, raw_p) in acc.lock_scopes {
        let trimmed = raw_p.trim();
        if trimmed.is_empty() {
            return Err(format!("line {ln}: empty entry in lock_scope"));
        }
        let canon = canonicalize_path(Path::new(trimmed), workspace)
            .map_err(|e| format!("line {ln}: invalid lock_scope entry '{trimmed}': {e}"))?;
        if !policy.initial_locked_scopes.contains(&canon) {
            policy.initial_locked_scopes.push(canon);
        }
    }

    if let Some((ln, v)) = acc.scalars.get("require_tests_before_push") {
        policy.require_tests_before_push = Some(parse_bool(v, *ln, "require_tests_before_push")?);
    }
    if let Some((ln, v)) = acc.scalars.get("require_read_before_write") {
        policy.require_read_before_write = Some(parse_bool(v, *ln, "require_read_before_write")?);
    }
    if let Some((ln, v)) = acc.scalars.get("max_steps") {
        let n = v
            .parse::<u64>()
            .map_err(|_| format!("line {ln}: invalid integer '{v}' for max_steps"))?;
        policy.max_steps = Some(n);
    }
    if let Some((ln, v)) = acc.scalars.get("max_modified_files") {
        let n = v
            .parse::<u64>()
            .map_err(|_| format!("line {ln}: invalid integer '{v}' for max_modified_files"))?;
        policy.max_modified_files = Some(n);
    }
    if let Some((ln, v)) = acc.scalars.get("max_consecutive_same_file_writes") {
        let n = v.parse::<u64>().map_err(|_| {
            format!("line {ln}: invalid integer '{v}' for max_consecutive_same_file_writes")
        })?;
        policy.max_consecutive_same_file_writes = Some(n);
    }
    if let Some((ln, v)) = acc.scalars.get("initial_phase") {
        let ph = v.trim().to_ascii_lowercase();
        match ph.as_str() {
            "unrestricted" | "explore" | "implement" | "verify" | "release" => {
                policy.initial_phase = Some(ph);
            }
            other => {
                return Err(format!(
                    "line {ln}: invalid initial_phase '{other}' (expected: unrestricted, explore, implement, verify, release)"
                ));
            }
        }
    }

    // Finalize Layer-2 declarative custom rules with strict validation.
    let mut seen_ids = BTreeSet::new();
    for draft in acc.rules {
        let rule = finalize_rule(draft, workspace)?;
        if !seen_ids.insert(rule.id.clone()) {
            return Err(format!(
                "duplicate custom rule id '{}' rejected (fail-closed)",
                rule.id
            ));
        }
        policy.custom_rules.push(rule);
    }

    let has_explicit_mode = acc.scalars.contains_key("mode");
    let enforce_mode = match acc.scalars.get("mode") {
        None => "enforce".to_string(),
        Some((ln, v)) => {
            let m = v.trim().to_ascii_lowercase();
            match m.as_str() {
                "enforce" | "observe" => m,
                other => {
                    return Err(format!(
                        "line {ln}: invalid mode '{other}' (expected 'enforce' or 'observe')"
                    ));
                }
            }
        }
    };

    let mut safe_commands = Vec::new();
    for (ln, raw_cmd) in acc.safe_commands {
        let valid = validate_safe_command_prefix(&raw_cmd)
            .map_err(|e| format!("line {ln}: {e}"))?;
        if !safe_commands.contains(&valid) {
            safe_commands.push(valid);
        }
    }

    let mut test_commands = Vec::new();
    for (ln, raw_cmd) in acc.test_commands {
        let valid = validate_safe_command_prefix(&raw_cmd)
            .map_err(|e| format!("line {ln}: {e}"))?;
        if !test_commands.contains(&valid) {
            test_commands.push(valid.clone());
        }
        // Any declared verified test command is also permitted in Safe-Exec `safe_commands`.
        if !safe_commands.contains(&valid) {
            safe_commands.push(valid);
        }
    }

    let mut tool_capabilities = Vec::new();
    for (ln, raw_tc) in acc.tool_capabilities {
        tool_capabilities.push(parse_tool_capability_entry(ln, &raw_tc)?);
    }

    let mut seen_quota_ids = BTreeSet::new();
    for (ln, raw_q) in acc.action_quotas {
        let q = parse_action_quota_entry(ln, &raw_q)?;
        if !seen_quota_ids.insert(q.id.clone()) {
            return Err(format!("line {ln}: duplicate action_quotas id '{}'", q.id));
        }
        policy.action_quotas.push(q);
    }

    let mut seen_prereq_ids = BTreeSet::new();
    for (ln, raw_p) in acc.prerequisites {
        let p = parse_prerequisite_entry(ln, &raw_p)?;
        if !seen_prereq_ids.insert(p.id.clone()) {
            return Err(format!("line {ln}: duplicate prerequisites id '{}'", p.id));
        }
        policy.prerequisites.push(p);
    }

    // Self-protect AGENTS.md so the agent cannot weaken its own contract at runtime.
    let auto_prot = maybe_auto_protect(&mut policy, workspace, agents_md_path)?;

    Ok(CompiledAgentsPolicy {
        policy,
        plugins,
        safe_commands,
        test_commands,
        enforce_mode,
        has_explicit_mode,
        tool_capabilities,
        block_count: acc.block_count,
        source_file: agents_md_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<memory>".to_string()),
        global_source: None,
        auto_protected_agents_md: auto_prot,
    })
}

fn finalize_rule(draft: RawRuleDraft, workspace: &Path) -> Result<CustomRuleSpec, String> {
    let ln = draft.start_line;
    let id = draft
        .id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("line {ln}: custom rule missing required non-empty 'id'"))?;
    let effect_raw = draft
        .effect
        .ok_or_else(|| format!("line {ln}: custom rule '{id}' missing required 'effect' ('deny' or 'require_approval')"))?;
    let effect = match effect_raw.as_str() {
        "deny" => "deny".to_string(),
        "require_approval" | "requireApproval" => "requireApproval".to_string(),
        other => {
            return Err(format!(
                "line {ln}: custom rule '{id}' has invalid effect '{other}' (expected 'deny' or 'require_approval')"
            ))
        }
    };
    if !draft.has_when {
        return Err(format!(
            "line {ln}: custom rule '{id}' missing required 'when:' condition block"
        ));
    }

    let action = match draft.action.as_deref().unwrap_or("any") {
        "any" | "*" => "any",
        "fs_read" | "fsRead" => "fsRead",
        "fs_write" | "fsWrite" => "fsWrite",
        "fs_delete" | "fsDelete" => "fsDelete",
        "git_read" | "gitRead" => "gitRead",
        "git_push" | "gitPush" => "gitPush",
        "http_request" | "httpRequest" | "http_fetch" => "httpRequest",
        "sql_query" | "sqlQuery" => "sqlQuery",
        "mcp_tool" | "mcpTool" => "mcpTool",
        other => {
            return Err(format!(
                "line {ln}: custom rule '{id}' has unknown action '{other}' (fail-closed)"
            ))
        }
    }
    .to_string();

    let path_prefix = match draft.path_prefix {
        Some((pln, raw_p)) => Some(
            canonicalize_path(Path::new(&raw_p), workspace).map_err(|e| {
                format!("line {pln}: invalid path_prefix '{raw_p}' in rule '{id}': {e}")
            })?,
        ),
        None => None,
    };

    let host = match draft.host {
        Some(h) => Some(validate_host_entry(&h)?),
        None => None,
    };

    let message = draft
        .message
        .unwrap_or_else(|| format!("Blocked by AGENTS.md custom rule '{id}'."));
    let hint = draft.hint.unwrap_or_else(|| {
        if effect == "requireApproval" {
            format!("Request single-use host approval tag 'rule:{id}' before retrying.")
        } else {
            format!("Satisfy AGENTS.md custom rule '{id}' before retrying.")
        }
    });

    Ok(CustomRuleSpec {
        id,
        condition: RuleConditionSpec {
            action,
            path_prefix,
            path_ext: draft.path_ext,
            branch: draft.branch,
            branch_prefix: draft.branch_prefix,
            force_push: draft.force_push,
            host,
            http_method: draft.http_method.map(|m| m.to_ascii_uppercase()),
            table: draft.table.map(|t| t.to_ascii_lowercase()),
            table_prefix: draft.table_prefix.map(|t| t.to_ascii_lowercase()),
            sql_destructive: draft.sql_destructive,
            state_tainted: draft.state_tainted,
            state_tests_passed: draft.state_tests_passed,
            min_step_count: draft.min_step_count,
        },
        effect,
        message,
        hint,
    })
}

fn maybe_auto_protect(
    policy: &mut PolicyConfig,
    workspace: &Path,
    agents_md_path: Option<&Path>,
) -> Result<bool, String> {
    // Also self-protect local hook & MCP wiring files if they exist in the workspace
    // so an agent cannot silently remove the guard hooks from `.claude/` / `.codex/` / `.cursor/` / `.gemini/`.
    for rel in [
        ".claude/settings.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".cursor/hooks.json",
        ".cursor/mcp.json",
        ".gemini/settings.json",
        ".git/hooks",
    ] {
        let candidate = workspace.join(rel);
        if candidate.exists() {
            if let Ok(canon) = canonicalize_path(&candidate, workspace) {
                if !policy.protected_paths.contains(&canon) {
                    policy.protected_paths.push(canon);
                }
            }
        }
    }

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
            let lang = info
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseSection {
    TopLevel,
    SimpleList(String),
    RulesList { when_indent: Option<usize> },
}

fn leading_spaces(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ').count()
}

fn parse_block(body: &str, start_line: usize, acc: &mut RawBlockAccumulator) -> Result<(), String> {
    let mut section = ParseSection::TopLevel;

    for (offset, raw_line) in body.lines().enumerate() {
        let line_no = start_line + offset;
        let stripped = strip_inline_comment(raw_line);
        let indent = leading_spaces(&stripped);
        let trimmed = stripped.trim();

        if trimmed.is_empty() {
            continue;
        }

        // Indent 0 always returns to top-level keys (unless continuing a 0-indent `- item` in a simple list).
        if indent == 0 && !trimmed.starts_with('-') {
            section = ParseSection::TopLevel;
        }

        match &mut section {
            ParseSection::RulesList { when_indent } => {
                if let Some(after_dash) = trimmed.strip_prefix('-') {
                    // New rule object `- id: ...` or bare `-`
                    *when_indent = None;
                    let mut draft = RawRuleDraft {
                        start_line: line_no,
                        ..Default::default()
                    };
                    let rest = after_dash.trim();
                    if !rest.is_empty() {
                        parse_rule_field(&mut draft, rest, line_no)?;
                    }
                    acc.rules.push(draft);
                    continue;
                }

                let draft = acc.rules.last_mut().ok_or_else(|| {
                    format!("line {line_no}: expected '- id: ...' item under 'rules:'")
                })?;

                if let Some(w_ind) = *when_indent {
                    if indent > w_ind {
                        parse_when_field(draft, trimmed, line_no)?;
                        continue;
                    } else {
                        *when_indent = None;
                    }
                }

                if trimmed == "when:" {
                    draft.has_when = true;
                    *when_indent = Some(indent);
                } else if let Some(after_when) = trimmed.strip_prefix("when:") {
                    let val = after_when.trim();
                    if val.starts_with('{') && val.ends_with('}') {
                        draft.has_when = true;
                        let inner = &val[1..val.len() - 1];
                        for part in inner.split(',') {
                            let p = part.trim();
                            if p.is_empty() {
                                continue;
                            }
                            parse_when_field(draft, p, line_no)?;
                        }
                    } else {
                        return Err(format!(
                            "line {line_no}: 'when:' must be followed by indented predicates or inline '{{ key: val, ... }}'"
                        ));
                    }
                } else {
                    parse_rule_field(draft, trimmed, line_no)?;
                }
                continue;
            }
            ParseSection::SimpleList(key) => {
                if let Some(item_raw) = trimmed.strip_prefix('-') {
                    let item = unquote(item_raw.trim())?;
                    if item.is_empty() {
                        return Err(format!("line {line_no}: empty list item under '{key}'"));
                    }
                    push_list_item(acc, key, line_no, item)?;
                    continue;
                }
            }
            ParseSection::TopLevel => {}
        }

        // Top-level key: value parsing
        if trimmed.starts_with('-') {
            return Err(format!(
                "line {line_no}: unexpected list item '{trimmed}' without a preceding list key"
            ));
        }

        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            return Err(format!(
                "line {line_no}: syntax error '{trimmed}', expected 'key: value'"
            ));
        };
        let key = k_raw.trim();
        let val = v_raw.trim();

        match key {
            "rules" => {
                if !val.is_empty() {
                    return Err(format!(
                        "line {line_no}: 'rules:' must be followed by indented '- id: ...' entries"
                    ));
                }
                section = ParseSection::RulesList { when_indent: None };
            }
            "extends"
            | "use"
            | "plugins"
            | "safe_commands"
            | "test_commands"
            | "tool_capabilities"
            | "action_quotas"
            | "prerequisites"
            | "test_exempt_extensions"
            | "protect_paths"
            | "lock_scope"
            | "secret_names"
            | "protected_branches"
            | "allowed_hosts" => {
                mark_list_key_present(acc, key);
                if val.is_empty() {
                    section = ParseSection::SimpleList(key.to_string());
                } else if val.starts_with('[') && val.ends_with(']') {
                    section = ParseSection::TopLevel;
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
            | "max_modified_files"
            | "max_consecutive_same_file_writes"
            | "initial_phase"
            | "mode"
            | "inherit_defaults" => {
                section = ParseSection::TopLevel;
                if val.is_empty() {
                    return Err(format!("line {line_no}: missing value for scalar key '{key}'"));
                }
                let cleaned = unquote(val)?;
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
                     Valid keys: use, extends, plugins, mode, safe_commands, test_commands, tool_capabilities, \
                     action_quotas, prerequisites, test_exempt_extensions, rules, protect_paths, lock_scope, \
                     secret_names, protected_branches, allowed_hosts, require_tests_before_push, \
                     require_read_before_write, max_steps, max_modified_files, \
                     max_consecutive_same_file_writes, initial_phase, inherit_defaults"
                ));
            }
        }
    }

    Ok(())
}

fn parse_rule_field(draft: &mut RawRuleDraft, line: &str, line_no: usize) -> Result<(), String> {
    let Some((k_raw, v_raw)) = line.split_once(':') else {
        return Err(format!(
            "line {line_no}: expected 'key: value' inside rule entry, got '{line}'"
        ));
    };
    let key = k_raw.trim();
    let val = unquote(v_raw.trim())?;
    match key {
        "id" => draft.id = Some(val),
        "effect" => draft.effect = Some(val),
        "message" => draft.message = Some(val),
        "hint" => draft.hint = Some(val),
        other => {
            return Err(format!(
                "line {line_no}: unknown field '{other}' inside custom rule (valid: id, when, effect, message, hint)"
            ))
        }
    }
    Ok(())
}

fn parse_when_field(draft: &mut RawRuleDraft, line: &str, line_no: usize) -> Result<(), String> {
    let Some((k_raw, v_raw)) = line.split_once(':') else {
        return Err(format!(
            "line {line_no}: expected 'predicate: value' inside 'when:', got '{line}'"
        ));
    };
    let key = k_raw.trim();
    let val = unquote(v_raw.trim())?;
    if val.is_empty() {
        return Err(format!(
            "line {line_no}: empty value for 'when.{key}' rejected (fail-closed)"
        ));
    }
    match key {
        "action" => draft.action = Some(val),
        "path_prefix" => draft.path_prefix = Some((line_no, val)),
        "path_ext" => draft.path_ext = Some(val),
        "branch" => draft.branch = Some(val),
        "branch_prefix" => draft.branch_prefix = Some(val),
        "force_push" => draft.force_push = Some(parse_bool(&val, line_no, "when.force_push")?),
        "host" => draft.host = Some(val),
        "http_method" => draft.http_method = Some(val),
        "table" => draft.table = Some(val),
        "table_prefix" => draft.table_prefix = Some(val),
        "sql_destructive" => {
            draft.sql_destructive = Some(parse_bool(&val, line_no, "when.sql_destructive")?)
        }
        "state_tainted" => {
            draft.state_tainted = Some(parse_bool(&val, line_no, "when.state_tainted")?)
        }
        "state_tests_passed" => {
            draft.state_tests_passed =
                Some(parse_bool(&val, line_no, "when.state_tests_passed")?)
        }
        "min_step_count" => {
            let n = val
                .parse::<u64>()
                .map_err(|_| format!("line {line_no}: invalid integer '{val}' for when.min_step_count"))?;
            draft.min_step_count = Some(n);
        }
        other => {
            return Err(format!(
                "line {line_no}: unknown 'when:' predicate '{other}' rejected (fail-closed). \
                 Valid predicates: action, path_prefix, path_ext, branch, branch_prefix, \
                 force_push, host, http_method, table, table_prefix, sql_destructive, \
                 state_tainted, state_tests_passed, min_step_count"
            ))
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
        "extends" => acc.extends.push(item),
        "use" => acc.use_plugins.push(item),
        "plugins" => acc.plugins.push(item),
        "safe_commands" => acc.safe_commands.push((line_no, item)),
        "test_commands" => acc.test_commands.push((line_no, item)),
        "tool_capabilities" => acc.tool_capabilities.push((line_no, item)),
        "action_quotas" => acc.action_quotas.push((line_no, item)),
        "prerequisites" => acc.prerequisites.push((line_no, item)),
        "test_exempt_extensions" => acc.test_exempt_exts.push(item),
        "protect_paths" => acc.protect_paths.push((line_no, item)),
        "lock_scope" => acc.lock_scopes.push((line_no, item)),
        "secret_names" => acc.secret_names.push(item),
        "protected_branches" => acc.protected_branches.push(item),
        "allowed_hosts" => acc.allowed_hosts.push(item),
        _ => return Err(format!("line {line_no}: internal error for key '{key}'")),
    }
    Ok(())
}

fn normalize_action_kind(ln: usize, raw: &str) -> Result<String, String> {
    match raw.trim() {
        "any" | "*" => Ok("any".to_string()),
        "fs_read" | "fsRead" => Ok("fsRead".to_string()),
        "fs_write" | "fsWrite" => Ok("fsWrite".to_string()),
        "fs_delete" | "fsDelete" => Ok("fsDelete".to_string()),
        "git_read" | "gitRead" => Ok("gitRead".to_string()),
        "git_push" | "gitPush" => Ok("gitPush".to_string()),
        "http_request" | "httpRequest" | "http_fetch" => Ok("httpRequest".to_string()),
        "sql_query" | "sqlQuery" => Ok("sqlQuery".to_string()),
        "mcp_tool" | "mcpTool" => Ok("mcpTool".to_string()),
        other => Err(format!("line {ln}: unknown action kind '{other}' (fail-closed)")),
    }
}

/// Parses `"<pattern>: <read_only|local_mutate|external_network|privileged>"`.
fn parse_tool_capability_entry(ln: usize, raw: &str) -> Result<ToolCapabilityRule, String> {
    let Some((pat_raw, cap_raw)) = raw.rsplit_once(':') else {
        return Err(format!(
            "line {ln}: invalid tool_capabilities entry '{raw}' (expected 'pattern: capability')"
        ));
    };
    let pattern = pat_raw.trim().to_string();
    if pattern.is_empty() || pattern.contains(char::is_whitespace) {
        return Err(format!("line {ln}: invalid tool pattern '{pattern}'"));
    }
    let capability = match cap_raw.trim() {
        "read_only" | "readOnly" => "readOnly".to_string(),
        "local_mutate" | "localMutate" => "localMutate".to_string(),
        "external_network" | "externalNetwork" => "externalNetwork".to_string(),
        "privileged" => "privileged".to_string(),
        other => {
            return Err(format!(
                "line {ln}: invalid tool capability '{other}' (expected read_only, local_mutate, external_network, or privileged)"
            ));
        }
    };
    Ok(ToolCapabilityRule {
        pattern,
        capability,
    })
}

/// Parses `"<id>: <action> <= <max_count>"` (e.g. `"max-deletes: fs_delete <= 2"`).
fn parse_action_quota_entry(ln: usize, raw: &str) -> Result<ActionQuotaSpec, String> {
    let Some((id_raw, rest)) = raw.split_once(':') else {
        return Err(format!(
            "line {ln}: invalid action_quotas entry '{raw}' (expected 'id: action <= max_count')"
        ));
    };
    let id = id_raw.trim().to_string();
    if id.is_empty() {
        return Err(format!("line {ln}: empty id in action_quotas"));
    }
    let Some((act_raw, num_raw)) = rest.split_once("<=") else {
        return Err(format!(
            "line {ln}: invalid action_quotas '{raw}' (missing '<= <max_count>')"
        ));
    };
    let action = normalize_action_kind(ln, act_raw)?;
    let max_count = num_raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("line {ln}: invalid max_count '{}' in action_quotas", num_raw.trim()))?;
    Ok(ActionQuotaSpec {
        id,
        action,
        max_count,
    })
}

/// Parses `"<id>: <target_action> requires <milestone> [since <invalidator_action>]"`.
fn parse_prerequisite_entry(ln: usize, raw: &str) -> Result<PrerequisiteSpec, String> {
    let Some((id_raw, rest)) = raw.split_once(':') else {
        return Err(format!(
            "line {ln}: invalid prerequisites entry '{raw}' (expected 'id: action requires milestone [since action]')"
        ));
    };
    let id = id_raw.trim().to_string();
    if id.is_empty() {
        return Err(format!("line {ln}: empty id in prerequisites"));
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() == 3 && tokens[1] == "requires" {
        Ok(PrerequisiteSpec {
            id,
            target_action: normalize_action_kind(ln, tokens[0])?,
            require_milestone: tokens[2].to_string(),
            invalidated_by: None,
        })
    } else if tokens.len() == 5 && tokens[1] == "requires" && tokens[3] == "since" {
        Ok(PrerequisiteSpec {
            id,
            target_action: normalize_action_kind(ln, tokens[0])?,
            require_milestone: tokens[2].to_string(),
            invalidated_by: Some(normalize_action_kind(ln, tokens[4])?),
        })
    } else {
        Err(format!(
            "line {ln}: invalid prerequisites entry '{raw}' (expected 'id: <action> requires <milestone> [since <action>]')"
        ))
    }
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

```rust
fn main() {}
```

```agent-guard
protect_paths:
  - migrations
  - Cargo.lock
require_read_before_write: true
require_tests_before_push: true
allowed_hosts: [api.github.com, docs.rs]
max_steps: 42
```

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
        assert_eq!(compiled.policy.require_read_before_write, Some(true));
        assert_eq!(compiled.policy.require_tests_before_push, Some(true));
        assert_eq!(compiled.policy.max_steps, Some(42));
        assert_eq!(
            compiled.policy.allowed_hosts,
            vec!["api.github.com".to_string(), "docs.rs".to_string()]
        );
        assert!(compiled.policy.secret_names.contains(&".env.staging".to_string()));
        assert!(compiled.policy.protected_branches.contains(&"release".to_string()));
        assert_eq!(compiled.policy.protected_paths.len(), 3);
    }

    #[test]
    fn test_compile_presets_custom_rules_and_plugins() {
        let md = r#"
```agent-guard
extends:
  - coding/strict@v1
  - db/readonly
plugins: [finance]
allowed_hosts:
  - api.github.com
rules:
  - id: no-delete-sql
    when:
      action: fs_delete
      path_ext: .sql
    effect: deny
    message: "No deleting SQL files"
    hint: "Add a rollback migration instead."

  - id: prod-table-approval
    when:
      action: sql_query
      table_prefix: prod_
    effect: require_approval
    message: "Production table requires approval"
    hint: "Request rule:prod-table-approval."
```
"#;
        let compiled = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(
            compiled.policy.extends,
            vec!["coding/strict@v1".to_string(), "db/readonly".to_string()]
        );
        assert_eq!(compiled.plugins, vec!["finance".to_string()]);
        assert_eq!(compiled.policy.custom_rules.len(), 2);
        assert_eq!(compiled.policy.custom_rules[0].id, "no-delete-sql");
        assert_eq!(compiled.policy.custom_rules[0].effect, "deny");
        assert_eq!(
            compiled.policy.custom_rules[0].condition.path_ext.as_deref(),
            Some(".sql")
        );
        assert_eq!(compiled.policy.custom_rules[1].effect, "requireApproval");
        assert_eq!(
            compiled.policy.custom_rules[1].condition.table_prefix.as_deref(),
            Some("prod_")
        );
    }

    #[test]
    fn test_unknown_key_rejected_fail_closed() {
        let md = "```agent-guard\nprotect_path:\n  - Cargo.lock\n```\n";
        let err = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("unknown AGENTS.md rule key 'protect_path'"));
    }

    #[test]
    fn test_unknown_when_predicate_rejected_fail_closed() {
        let md = r#"
```agent-guard
rules:
  - id: bad-rule
    when:
      action: fs_write
      bogus_pred: foo
    effect: deny
```
"#;
        let err = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("unknown 'when:' predicate 'bogus_pred'"));
    }

    #[test]
    fn test_duplicate_rule_id_rejected_fail_closed() {
        let md = r#"
```agent-guard
rules:
  - id: dup
    when:
      action: fs_write
    effect: deny
  - id: dup
    when:
      action: fs_delete
    effect: deny
```
"#;
        let err = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("duplicate custom rule id 'dup'"));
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

    #[test]
    fn test_long_horizon_keys_compile_and_validate() {
        let md = r#"
```agent-guard
extends:
  - coding/strict@v1
initial_phase: explore
lock_scope:
  - src/auth
  - tests/auth
max_modified_files: 8
max_consecutive_same_file_writes: 4
```
"#;
        let compiled = compile_agents_md_str(md, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(compiled.policy.initial_phase.as_deref(), Some("explore"));
        assert_eq!(compiled.policy.initial_locked_scopes.len(), 2);
        assert_eq!(compiled.policy.max_modified_files, Some(8));
        assert_eq!(compiled.policy.max_consecutive_same_file_writes, Some(4));

        let bad = "```agent-guard\ninitial_phase: yolo\n```\n";
        let err = compile_agents_md_str(bad, Path::new("/tmp"), None, true).unwrap_err();
        assert!(err.contains("invalid initial_phase 'yolo'"));

        // Safe commands allowlist compiles clean prefixes and rejects dangerous interpreters!
        let sc_ok = "```agent-guard\nsafe_commands:\n  - \"cargo check\"\n  - \"pytest\"\n```\n";
        let compiled_sc = compile_agents_md_str(sc_ok, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(
            compiled_sc.safe_commands,
            vec!["cargo check".to_string(), "pytest".to_string()]
        );
        let sc_bad = "```agent-guard\nsafe_commands:\n  - \"bash\"\n```\n";
        assert!(compile_agents_md_str(sc_bad, Path::new("/tmp"), None, true).is_err());

        // v1.1: tool_capabilities, action_quotas, prerequisites!
        let v11_md = r#"
```agent-guard
use:
  - guard/fail-closed-unknown
  - guard/mcp-privileged-approval
  - flow/action-quota
  - flow/prerequisite
tool_capabilities:
  - "mcp__context7__*: read_only"
  - "mcp__slack__post_*: external_network"
  - "mcp__github__create_*: privileged"
action_quotas:
  - "max-http: http_request <= 3"
prerequisites:
  - "sec-before-push: git_push requires security_scan since fs_write"
```
"#;
        let compiled_v11 = compile_agents_md_str(v11_md, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(compiled_v11.tool_capabilities.len(), 3);
        assert_eq!(compiled_v11.policy.action_quotas.len(), 1);
        assert_eq!(compiled_v11.policy.action_quotas[0].max_count, 3);
        assert_eq!(compiled_v11.policy.prerequisites.len(), 1);
        assert_eq!(
            compiled_v11.policy.prerequisites[0].require_milestone,
            "security_scan"
        );

        // v1.3: mode: observe|enforce and test_commands auto-wiring into safe_commands!
        let v13_md = r#"
```agent-guard
mode: observe
test_commands:
  - "cargo test"
  - "pytest"
```
"#;
        let compiled_v13 = compile_agents_md_str(v13_md, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(compiled_v13.enforce_mode, "observe");
        assert_eq!(compiled_v13.test_commands, vec!["cargo test", "pytest"]);
        assert!(compiled_v13.safe_commands.contains(&"cargo test".to_string()));
        assert!(compile_agents_md_str("```agent-guard\nmode: yolo\n```\n", Path::new("/tmp"), None, true).is_err());
    }

    #[test]
    fn test_merge_global_and_project_monotonic_hardening() {
        let g_md = r#"
```agent-guard
secret_names: [custom_secret.key]
protect_paths: [infra]
max_steps: 60
max_modified_files: 12
safe_commands: ["cargo check"]
rules:
  - id: global-no-sql-del
    when: { action: fs_delete, path_ext: .sql }
    effect: deny
    message: "global no sql delete"
```
"#;
        let p_md = r#"
```agent-guard
protect_paths: [migrations]
max_steps: 100
max_modified_files: 8
allowed_hosts: [docs.rs]
require_read_before_write: true
```
"#;
        let g = compile_agents_md_str(g_md, Path::new("/tmp"), None, true).unwrap();
        let p = compile_agents_md_str(p_md, Path::new("/tmp"), None, true).unwrap();
        let merged = merge_global_and_project(g, p);

        // Stricter caps win!
        assert_eq!(merged.policy.max_steps, Some(60));
        assert_eq!(merged.policy.max_modified_files, Some(8));
        // Protective sets & rules unioned!
        assert!(merged.policy.secret_names.contains(&"custom_secret.key".to_string()));
        assert_eq!(merged.policy.custom_rules.len(), 1);
        assert_eq!(merged.policy.custom_rules[0].id, "global-no-sql-del");
        assert_eq!(merged.policy.require_read_before_write, Some(true));
        assert!(merged.safe_commands.contains(&"cargo check".to_string()));
        assert_eq!(merged.policy.allowed_hosts, vec!["docs.rs".to_string()]);
        assert!(merged.global_source.is_some());
    }
}
