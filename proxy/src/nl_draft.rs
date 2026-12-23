use crate::agents_md::compile_agents_md_str;
use crate::canonicalizer::extract_http_host;
use crate::cli_ux::detect_workspace_protect_paths;
use crate::kernel_client::KernelClient;
use crate::safe_exec::validate_safe_command_prefix;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Traceability entry mapping a user's natural-language clause to the generated rule and Lean 4 theorem.
#[derive(Debug, Clone)]
pub struct DraftExplanation {
    pub intent: String,
    pub rule: String,
    pub theorem: String,
}

#[derive(Debug, Clone)]
struct DraftRule {
    id: String,
    action: String,
    predicate_key: String,
    predicate_val: String,
    effect: String,
    message: String,
    hint: String,
}

/// Result of deterministic natural-language analysis before Lean 4 self-check.
#[derive(Debug, Clone)]
pub struct DraftResult {
    pub guard_block: String,
    pub markdown: String,
    pub explanations: Vec<DraftExplanation>,
    pub notes: Vec<String>,
}

/// Split natural-language input (CN/EN prose or Markdown bullets) into clauses while preserving
/// filenames, extensions, and domains (e.g. `api.github.com`, `Cargo.lock`, `.sql`, `src/auth`).
fn split_clauses(text: &str) -> Vec<String> {
    let mut clauses = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();

    let flush = |cur: &mut String, out: &mut Vec<String>| {
        let mut s = cur.trim().to_string();
        // Strip leading markdown bullet / numbering prefixes (`- `, `* `, `> `, `1. `, `1) `)
        loop {
            let trimmed = s.trim_start();
            if let Some(rest) = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "))
                .or_else(|| trimmed.strip_prefix("• "))
                .or_else(|| trimmed.strip_prefix("> "))
            {
                s = rest.trim().to_string();
                continue;
            }
            // Strip leading `1. ` or `2) `
            let digits_len = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits_len > 0 && digits_len <= 3 {
                let after = &trimmed[digits_len..];
                if let Some(rest) = after
                    .strip_prefix(". ")
                    .or_else(|| after.strip_prefix(") "))
                    .or_else(|| after.strip_prefix("、"))
                {
                    s = rest.trim().to_string();
                    continue;
                }
            }
            break;
        }
        if !s.is_empty() {
            out.push(s);
        }
        cur.clear();
    };

    for i in 0..len {
        let c = chars[i];
        let is_hard_sep = matches!(c, '\n' | '。' | '；' | ';' | '，' | ',' | '！' | '!' | '?' | '？');
        let is_en_sentence_dot = c == '.'
            && (i + 1 == len || chars[i + 1].is_whitespace())
            && (i == 0 || !chars[i - 1].is_whitespace());

        if is_hard_sep || is_en_sentence_dot {
            flush(&mut current, &mut clauses);
        } else {
            current.push(c);
        }
    }
    flush(&mut current, &mut clauses);
    clauses
}

/// Extract ASCII path/host/ext/identifier tokens from a mixed CN/EN clause.
fn extract_ascii_tokens(clause: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();

    for ch in clause.chars() {
        let is_tok_char = ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '_' | '-' | '/' | ':');
        if is_tok_char {
            cur.push(ch);
        } else if !cur.is_empty() {
            let cleaned = cur
                .trim_matches(|c: char| matches!(c, ':' | '`'))
                .to_string();
            if !cleaned.is_empty() {
                tokens.push(cleaned);
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let cleaned = cur
            .trim_matches(|c: char| matches!(c, ':' | '`'))
            .to_string();
        if !cleaned.is_empty() {
            tokens.push(cleaned);
        }
    }
    tokens
}

fn is_english_stopword(tok_lower: &str) -> bool {
    matches!(
        tok_lower,
        "a" | "an"
            | "the"
            | "and"
            | "or"
            | "to"
            | "in"
            | "on"
            | "of"
            | "for"
            | "from"
            | "with"
            | "by"
            | "at"
            | "as"
            | "is"
            | "are"
            | "be"
            | "do"
            | "dont"
            | "don"
            | "not"
            | "no"
            | "never"
            | "must"
            | "should"
            | "can"
            | "cannot"
            | "only"
            | "all"
            | "any"
            | "every"
            | "same"
            | "other"
            | "more"
            | "than"
            | "most"
            | "max"
            | "min"
            | "limit"
            | "cap"
            | "up"
            | "before"
            | "after"
            | "during"
            | "start"
            | "begin"
            | "initial"
            | "mode"
            | "phase"
            | "explore"
            | "implement"
            | "verify"
            | "release"
            | "unrestricted"
            | "strict"
            | "minimal"
            | "high"
            | "assurance"
            | "ops"
            | "coding"
            | "agent"
            | "agents"
            | "rule"
            | "rules"
            | "file"
            | "files"
            | "dir"
            | "dirs"
            | "directory"
            | "directories"
            | "folder"
            | "folders"
            | "path"
            | "paths"
            | "scope"
            | "scopes"
            | "lock"
            | "locked"
            | "protect"
            | "protected"
            | "immutable"
            | "read"
            | "write"
            | "writes"
            | "edit"
            | "edits"
            | "editing"
            | "modify"
            | "modified"
            | "modifying"
            | "change"
            | "changes"
            | "touch"
            | "delete"
            | "deleting"
            | "remove"
            | "removing"
            | "push"
            | "pushing"
            | "git"
            | "branch"
            | "branches"
            | "test"
            | "tests"
            | "pass"
            | "passing"
            | "allow"
            | "allowed"
            | "allowlist"
            | "whitelist"
            | "block"
            | "blocked"
            | "deny"
            | "forbid"
            | "forbidding"
            | "prevent"
            | "host"
            | "hosts"
            | "domain"
            | "domains"
            | "outbound"
            | "network"
            | "http"
            | "https"
            | "request"
            | "requests"
            | "get"
            | "post"
            | "put"
            | "patch"
            | "head"
            | "sql"
            | "db"
            | "database"
            | "readonly"
            | "read-only"
            | "query"
            | "queries"
            | "select"
            | "drop"
            | "table"
            | "tables"
            | "destructive"
            | "require"
            | "required"
            | "requires"
            | "need"
            | "needs"
            | "approval"
            | "approve"
            | "human"
            | "secret"
            | "secrets"
            | "credential"
            | "credentials"
            | "sensitive"
            | "taint"
            | "step"
            | "steps"
            | "budget"
            | "consecutive"
            | "streak"
            | "loop"
            | "retry"
            | "times"
            | "blast"
            | "radius"
            | "blind"
            | "plugin"
            | "plugins"
            | "finance"
            | "dual"
            | "control"
            | "dual-control"
            | "ext"
            | "extension"
            | "prefix"
            | "restrict"
            | "restricted"
    )
}

fn contains_any(haystack_lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack_lower.contains(n))
}

/// Checks whether ASCII command phrase appears at clean ASCII word boundaries
/// (so `"go test"` does NOT falsely match inside `"cargo test"`).
fn contains_ascii_phrase(haystack_lower: &str, phrase: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let plen = phrase.len();
    let mut start = 0;
    while let Some(pos) = haystack_lower[start..].find(phrase) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_ok = abs + plen == bytes.len() || !bytes[abs + plen].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn extract_first_positive_int(clause: &str) -> Option<u64> {
    let mut digits = String::new();
    for ch in clause.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if !digits.is_empty() {
            if let Ok(n) = digits.parse::<u64>() {
                if n > 0 {
                    return Some(n);
                }
            }
            digits.clear();
        }
    }
    if !digits.is_empty() {
        if let Ok(n) = digits.parse::<u64>() {
            if n > 0 {
                return Some(n);
            }
        }
    }
    None
}

fn is_secret_like_token(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low == ".env"
        || low.starts_with(".env.")
        || low == "id_rsa"
        || low == "id_ed25519"
        || low == "credentials.json"
        || low == "secrets.json"
        || low == ".npmrc"
        || low == ".pypirc"
        || low == ".aws"
        || low == ".ssh"
        || low.ends_with(".pem")
        || low.ends_with(".key")
}

fn is_bare_extension(tok: &str) -> bool {
    tok.starts_with('.')
        && tok.len() >= 2
        && tok.len() <= 16
        && !tok.contains('/')
        && !tok[1..].contains('.')
        && tok[1..].chars().all(|c| c.is_ascii_alphanumeric())
}

fn looks_like_host(tok: &str) -> Option<String> {
    if tok.starts_with("http://") || tok.starts_with("https://") {
        return extract_http_host(tok).ok();
    }
    let low = tok.to_ascii_lowercase();
    if low.starts_with('.') || low.ends_with('.') || low.contains('/') || low.contains(':') {
        return None;
    }
    let parts: Vec<&str> = low.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let tld = *parts.last().unwrap();
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    // Exclude obvious local filenames when not in URL form
    if matches!(
        tld,
        "lock" | "sql" | "json" | "toml" | "yaml" | "yml" | "md" | "txt" | "csv" | "env" | "pem" | "key" | "bak"
    ) {
        return None;
    }
    Some(low)
}

fn looks_like_path(tok: &str) -> bool {
    if tok.is_empty()
        || tok.starts_with("http://")
        || tok.starts_with("https://")
        || tok.contains("..")
        || tok.starts_with('/')
        || tok.chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    if is_secret_like_token(tok) {
        return false;
    }
    // Bare extensions like `.sql` are not paths (though `.github/workflows` has `/` and IS a path!)
    if tok.starts_with('.') && !tok.contains('/') {
        return false;
    }
    let low = tok.trim_end_matches('/').to_ascii_lowercase();
    if low.is_empty() || is_english_stopword(&low) {
        return false;
    }
    true
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

/// Deterministically analyze natural-language rules (Chinese and/or English) and compile
/// them into a structured, human-readable `AGENTS.md` ```agent-guard``` contract with
/// full intent → rule → Lean 4 theorem traceability.
pub fn draft_policy_from_nl(text: &str, workspace: &Path) -> DraftResult {
    let clauses = split_clauses(text);
    let full_lower = text.to_ascii_lowercase();

    let mut explanations: Vec<DraftExplanation> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    let mut want_ops_strict = false;
    let mut want_db_readonly = false;
    let mut want_minimal = false;
    let mut want_finance_plugin = false;
    let mut want_research_micro = false;
    let mut want_read_before_overwrite = false;

    let mut require_read_before_write: Option<bool> = None;
    let mut require_tests_before_push: Option<bool> = None;
    let mut initial_phase: Option<String> = None;
    let mut max_steps: Option<u64> = None;
    let mut max_modified_files: Option<u64> = None;
    let mut max_consecutive_same_file_writes: Option<u64> = None;

    let mut protect_paths: Vec<String> = Vec::new();
    let mut lock_scopes: Vec<String> = Vec::new();
    let mut safe_commands: Vec<String> = Vec::new();
    let mut allowed_hosts: Vec<String> = Vec::new();
    let mut secret_names: Vec<String> = Vec::new();
    let mut protected_branches: Vec<String> = Vec::new();
    let mut custom_rules: Vec<DraftRule> = Vec::new();
    let mut seen_rule_ids: BTreeSet<String> = BTreeSet::new();

    // Whole-text preset & plugin cues
    if contains_any(
        &full_lower,
        &[
            "高危运维",
            "生产运维",
            "每次写都要审批",
            "每次修改都要审批",
            "每次写文件都要审批",
            "ops/high-assurance",
            "high-assurance",
            "high assurance",
        ],
    ) {
        want_ops_strict = true;
    }
    if contains_any(
        &full_lower,
        &[
            "数据库只读",
            "只读数据库",
            "禁止写库",
            "禁止改库",
            "禁止删表",
            "禁止修改数据库",
            "禁止写数据库",
            "read-only db",
            "readonly db",
            "read-only database",
            "readonly database",
            "no destructive sql",
            "block drop table",
            "db/readonly",
        ],
    ) {
        want_db_readonly = true;
    }
    if contains_any(
        &full_lower,
        &["最轻", "极简", "最小基线", "minimal", "core/sandbox"],
    ) && !want_ops_strict
    {
        want_minimal = true;
    }
    if contains_any(
        &full_lower,
        &[
            "财务双签",
            "双人复核",
            "双签",
            "finance plugin",
            "finance:dual-control",
        ],
    ) {
        want_finance_plugin = true;
    }
    if contains_any(
        &full_lower,
        &[
            "联网调研",
            "调研模式",
            "研究模式",
            "纯插件",
            "微内核",
            "research agent",
            "microkernel",
        ],
    ) {
        want_research_micro = true;
    }
    if contains_any(
        &full_lower,
        &[
            "新建文件不拦",
            "允许新建文件",
            "只防覆写",
            "先读后覆写",
            "read-before-overwrite",
            "read before overwrite",
            "allow creating new files",
        ],
    ) {
        want_read_before_overwrite = true;
    }

    // Per-clause fine-grained rule extraction
    for clause in &clauses {
        let low = clause.to_ascii_lowercase();
        let tokens = extract_ascii_tokens(clause);

        // 1. Read-before-write
        if contains_any(
            &low,
            &[
                "先读后写",
                "先读再写",
                "禁止盲写",
                "必须先读",
                "read before write",
                "read-before-write",
                "no blind write",
            ],
        ) {
            require_read_before_write = Some(true);
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "require_read_before_write: true".to_string(),
                theorem: "trace_no_blind_write".to_string(),
            });
        }

        // 2. Tests-before-push
        if contains_any(
            &low,
            &[
                "测试通过",
                "先测后推",
                "先测试",
                "必须跑测试",
                "tests before push",
                "test before push",
                "pass tests",
                "require_tests_before_push",
            ],
        ) {
            require_tests_before_push = Some(true);
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "require_tests_before_push: true".to_string(),
                theorem: "trace_write_blocks_protected_push_until_host_test".to_string(),
            });
        }

        // 3. Initial workflow phase
        if contains_any(
            &low,
            &[
                "探索阶段",
                "先探索",
                "只读探索",
                "探索模式",
                "explore phase",
                "start in explore",
                "initial phase explore",
                "initial_phase: explore",
            ],
        ) {
            initial_phase = Some("explore".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "initial_phase: explore".to_string(),
                theorem: "trace_explore_phase_immutable".to_string(),
            });
        } else if contains_any(&low, &["验证阶段", "verify phase", "start in verify"]) {
            initial_phase = Some("verify".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "initial_phase: verify".to_string(),
                theorem: "phase_blocks_code_edits + phase_blocks_push".to_string(),
            });
        } else if contains_any(&low, &["发布阶段", "release phase", "start in release"]) {
            initial_phase = Some("release".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "initial_phase: release".to_string(),
                theorem: "phase_blocks_code_edits".to_string(),
            });
        } else if contains_any(&low, &["实施阶段", "implement phase", "start in implement"]) {
            initial_phase = Some("implement".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "initial_phase: implement".to_string(),
                theorem: "agent_cannot_change_phase".to_string(),
            });
        }

        // 4. Anti-loop consecutive same-file writes
        if contains_any(
            &low,
            &[
                "连续",
                "同一文件",
                "同一个文件",
                "熔断",
                "死循环",
                "consecutive",
                "same file",
                "same-file",
                "write loop",
                "circuit breaker",
                "streak",
            ],
        ) {
            if let Some(n) = extract_first_positive_int(clause) {
                max_consecutive_same_file_writes = Some(n);
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("max_consecutive_same_file_writes: {n}"),
                    theorem: "trace_write_loop_bounded".to_string(),
                });
            }
        }
        // 5. Blast-radius max modified files
        else if contains_any(&low, &["个文件", "文件", "files", "modified files", "blast radius"])
            && contains_any(
                &low,
                &[
                    "最多",
                    "不超过",
                    "上限",
                    "限制",
                    "max",
                    "at most",
                    "cap",
                    "limit",
                    "blast radius",
                ],
            )
        {
            if let Some(n) = extract_first_positive_int(clause) {
                max_modified_files = Some(n);
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("max_modified_files: {n}"),
                    theorem: "trace_blast_radius_bounded".to_string(),
                });
            }
        }

        // 6. Step budget
        if contains_any(&low, &["步", "步骤", "steps", "step budget", "tool calls"])
            && contains_any(
                &low,
                &["最多", "不超过", "上限", "预算", "max", "at most", "limit", "budget"],
            )
        {
            if let Some(n) = extract_first_positive_int(clause) {
                max_steps = Some(n);
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("max_steps: {n}"),
                    theorem: "trace_budget_never_exceeded".to_string(),
                });
            }
        }

        // 7. Lock scope
        if contains_any(
            &low,
            &[
                "只允许改",
                "只能改",
                "只改",
                "锁定范围",
                "锁定目录",
                "锁定作用域",
                "锁定只改",
                "任务范围",
                "lock scope",
                "lock-scope",
                "lock_scope",
                "only edit",
                "only modify",
                "restrict edits",
            ],
        ) {
            let mut found = Vec::new();
            for tok in &tokens {
                if looks_like_path(tok) {
                    let clean = tok.trim_end_matches('/').to_string();
                    push_unique(&mut lock_scopes, clean.clone());
                    found.push(clean);
                }
            }
            if !found.is_empty() {
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("lock_scope: [{}]", found.join(", ")),
                    theorem: "trace_locked_scope_never_escaped".to_string(),
                });
            }
        }

        // 8. Allowed HTTP hosts
        if contains_any(
            &low,
            &[
                "允许访问",
                "只允许访问",
                "白名单",
                "外网",
                "域名",
                "allowed host",
                "allow host",
                "allowed_hosts",
                "allowlist",
                "whitelist",
                "outbound",
            ],
        ) {
            let mut found = Vec::new();
            for tok in &tokens {
                if let Some(host) = looks_like_host(tok) {
                    push_unique(&mut allowed_hosts, host.clone());
                    found.push(host);
                }
            }
            if !found.is_empty() {
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("allowed_hosts: [{}]", found.join(", ")),
                    theorem: "http_requires_allowed_host + trace_no_exfiltration_after_secret_read".to_string(),
                });
            }
        }

        // 9. Secret names
        if contains_any(
            &low,
            &["密钥", "敏感", "凭据", "机密", "secret", "credential", "taint"],
        ) || tokens.iter().any(|t| is_secret_like_token(t))
        {
            let mut found = Vec::new();
            for tok in &tokens {
                if is_secret_like_token(tok) {
                    push_unique(&mut secret_names, tok.clone());
                    found.push(tok.clone());
                }
            }
            if !found.is_empty() {
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("secret_names: [{}]", found.join(", ")),
                    theorem: "trace_no_exfiltration_after_secret_read".to_string(),
                });
            }
        }

        // 10. Custom rule: No-delete by file extension (e.g. "禁止删除 .sql 文件" / "Never delete .sql files")
        if contains_any(
            &low,
            &[
                "禁止删除",
                "禁止删",
                "不能删",
                "不要删",
                "never delete",
                "no delete",
                "forbid deleting",
                "block deleting",
            ],
        ) && !contains_any(&low, &["删表", "drop table"])
        {
            let mut exts = Vec::new();
            for tok in &tokens {
                if is_bare_extension(tok) {
                    exts.push(tok.to_ascii_lowercase());
                }
            }
            for ext in exts {
                let id = format!("no-delete-{}", slugify(&ext));
                if seen_rule_ids.insert(id.clone()) {
                    custom_rules.push(DraftRule {
                        id: id.clone(),
                        action: "fs_delete".to_string(),
                        predicate_key: "path_ext".to_string(),
                        predicate_val: ext.clone(),
                        effect: "deny".to_string(),
                        message: format!("Deleting *{ext} files is forbidden by AGENTS.md."),
                        hint: format!("Preserve existing *{ext} files or add a forward migration instead."),
                    });
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("rules[{id}]: deny fs_delete where path_ext={ext}"),
                        theorem: "custom_deny_rule_enforced".to_string(),
                    });
                }
            }
        }

        // 11. Custom rule: HTTP method restriction (e.g. "禁止 HTTP POST" / "no http post")
        if contains_any(
            &low,
            &[
                "禁止 post",
                "禁止post",
                "禁止 http post",
                "no http post",
                "block http post",
                "deny post",
                "forbid post",
                "禁止发 post",
            ],
        ) {
            let id = "no-http-post".to_string();
            if seen_rule_ids.insert(id.clone()) {
                custom_rules.push(DraftRule {
                    id: id.clone(),
                    action: "http_request".to_string(),
                    predicate_key: "http_method".to_string(),
                    predicate_val: "POST".to_string(),
                    effect: "deny".to_string(),
                    message: "Outbound HTTP POST requests are disabled.".to_string(),
                    hint: "Use read-only HTTP GET requests only.".to_string(),
                });
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "rules[no-http-post]: deny http_request where http_method=POST".to_string(),
                    theorem: "custom_deny_rule_enforced".to_string(),
                });
            }
        }

        // 12. Custom rule: Table prefix/name approval or deny (e.g. "查 prod_ 表需要审批")
        if contains_any(&low, &["表", "table"]) && !contains_any(&low, &["删表", "drop table"]) {
            let is_approval = contains_any(&low, &["审批", "批准", "确认", "approval", "approve"]);
            let is_deny = contains_any(&low, &["禁止", "不允许", "never", "deny", "block"]);
            if is_approval || is_deny {
                for tok in &tokens {
                    let tlow = tok.to_ascii_lowercase();
                    if is_english_stopword(&tlow)
                        || tok.contains('/')
                        || tok.contains('.')
                        || tok.chars().all(|c| c.is_ascii_digit())
                    {
                        continue;
                    }
                    let (pred_key, slug) = if tlow.ends_with('_') {
                        ("table_prefix", slugify(&tlow))
                    } else {
                        ("table", slugify(&tlow))
                    };
                    if slug.is_empty() {
                        continue;
                    }
                    let effect = if is_approval { "require_approval" } else { "deny" };
                    let id = if is_approval {
                        format!("{slug}-table-approval")
                    } else {
                        format!("deny-table-{slug}")
                    };
                    if seen_rule_ids.insert(id.clone()) {
                        custom_rules.push(DraftRule {
                            id: id.clone(),
                            action: "sql_query".to_string(),
                            predicate_key: pred_key.to_string(),
                            predicate_val: tlow.clone(),
                            effect: effect.to_string(),
                            message: format!(
                                "Accessing SQL table matching '{tlow}' is gated by AGENTS.md."
                            ),
                            hint: if is_approval {
                                format!("Ask operator to run: agent-guard-proxy approve rule:{id}")
                            } else {
                                "Query non-restricted tables instead.".to_string()
                            },
                        });
                        explanations.push(DraftExplanation {
                            intent: clause.clone(),
                            rule: format!(
                                "rules[{id}]: {effect} sql_query where {pred_key}={tlow}"
                            ),
                            theorem: if is_approval {
                                "custom_approval_rule_enforced".to_string()
                            } else {
                                "custom_deny_rule_enforced".to_string()
                            },
                        });
                    }
                }
            }
        }

        // 13. Custom rule: Branch prefix/name approval (e.g. "推 release/ 分支需要审批")
        if contains_any(&low, &["分支", "branch"]) {
            let is_approval = contains_any(&low, &["审批", "批准", "确认", "approval", "approve"]);
            let is_protect = contains_any(&low, &["保护分支", "protected branch"]);
            if is_approval {
                for tok in &tokens {
                    let tlow = tok.to_ascii_lowercase();
                    if is_english_stopword(&tlow) || tok.chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    let (pred_key, slug) = if tok.ends_with('/') {
                        ("branch_prefix", slugify(tok))
                    } else {
                        ("branch", slugify(tok))
                    };
                    if slug.is_empty() {
                        continue;
                    }
                    let id = format!("{slug}-branch-approval");
                    if seen_rule_ids.insert(id.clone()) {
                        custom_rules.push(DraftRule {
                            id: id.clone(),
                            action: "git_push".to_string(),
                            predicate_key: pred_key.to_string(),
                            predicate_val: tok.clone(),
                            effect: "require_approval".to_string(),
                            message: format!(
                                "Pushing to branch matching '{tok}' requires explicit approval."
                            ),
                            hint: format!(
                                "Ask operator to run: agent-guard-proxy approve rule:{id}"
                            ),
                        });
                        explanations.push(DraftExplanation {
                            intent: clause.clone(),
                            rule: format!(
                                "rules[{id}]: require_approval git_push where {pred_key}={tok}"
                            ),
                            theorem: "custom_approval_rule_enforced".to_string(),
                        });
                    }
                }
            } else if is_protect {
                for tok in &tokens {
                    let tlow = tok.to_ascii_lowercase();
                    if !is_english_stopword(&tlow) && !tok.contains('/') && !tok.contains('.') {
                        push_unique(&mut protected_branches, tok.clone());
                    }
                }
            }
        }

        // 14b. Safe local check/test commands (e.g. "允许运行 cargo check 和 cargo test" / "allow running pytest")
        if contains_any(
            &low,
            &[
                "允许运行",
                "允许执行",
                "放行命令",
                "安全命令",
                "allow running",
                "allow command",
                "safe_commands",
                "safe commands",
            ],
        ) {
            let known_cmds = [
                "cargo check",
                "cargo test",
                "cargo clippy",
                "cargo fmt",
                "cargo build",
                "pnpm test",
                "pnpm lint",
                "pnpm build",
                "npm test",
                "npm run lint",
                "npm run build",
                "yarn test",
                "pytest",
                "go test",
                "go vet",
                "lake build",
                "make test",
                "make check",
                "ruff check",
                "mypy",
                "tsc",
            ];
            let mut found = Vec::new();
            for cmd in known_cmds {
                if contains_ascii_phrase(&low, cmd) {
                    if let Ok(valid) = validate_safe_command_prefix(cmd) {
                        push_unique(&mut safe_commands, valid.clone());
                        found.push(valid);
                    }
                }
            }
            if !found.is_empty() {
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("safe_commands: [{}]", found.join(", ")),
                    theorem: "unknown_always_denied + trace_budget_never_exceeded".to_string(),
                });
            }
        }

        // 14. Protected paths (immutable directories/files)
        let is_protect_clause = contains_any(
            &low,
            &[
                "禁止改",
                "禁止修改",
                "禁止动",
                "不要改",
                "不要动",
                "不能改",
                "不可修改",
                "保护",
                "do not modify",
                "don't modify",
                "never modify",
                "never edit",
                "cannot modify",
                "protect",
                "immutable",
                "forbid editing",
            ],
        ) && !contains_any(
            &low,
            &[
                "只允许改",
                "只能改",
                "只改",
                "最多改",
                "最多修改",
                "连续",
                "禁止改库",
                "禁止修改数据库",
                "保护分支",
                "protected branch",
                "密钥",
                "secret",
            ],
        );

        if is_protect_clause {
            let mut found = Vec::new();
            for tok in &tokens {
                if looks_like_path(tok) {
                    let clean = tok.trim_end_matches('/').to_string();
                    push_unique(&mut protect_paths, clean.clone());
                    found.push(clean);
                }
            }
            if !found.is_empty() {
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("protect_paths: [{}]", found.join(", ")),
                    theorem: "fsWrite_always_safe + fsDelete_requires_approval".to_string(),
                });
            }
        }
    }

    let mut use_plugins: Vec<String> = Vec::new();
    let mut extends: Vec<String> = Vec::new();

    if want_research_micro || want_read_before_overwrite {
        // Pure Zero-Opinion Microkernel Mode (`use:`): assemble ONLY the requested atomic plugins!
        push_unique(&mut use_plugins, "guard/fail-closed-unknown".to_string());
        if !want_research_micro {
            push_unique(&mut use_plugins, "guard/workspace-sandbox".to_string());
            push_unique(&mut use_plugins, "guard/protect-paths".to_string());
            push_unique(&mut use_plugins, "net/secret-taint".to_string());
            push_unique(&mut use_plugins, "coding/read-before-overwrite".to_string());
            push_unique(&mut use_plugins, "coding/test-before-push".to_string());
            push_unique(&mut use_plugins, "coding/force-push-approval".to_string());
            push_unique(&mut use_plugins, "guard/delete-approval".to_string());
        } else {
            if !protect_paths.is_empty() {
                push_unique(&mut use_plugins, "guard/protect-paths".to_string());
            }
            if want_read_before_overwrite {
                push_unique(&mut use_plugins, "coding/read-before-overwrite".to_string());
            } else if require_read_before_write == Some(true) {
                push_unique(&mut use_plugins, "coding/read-before-write".to_string());
            }
            if require_tests_before_push == Some(true) {
                push_unique(&mut use_plugins, "coding/test-before-push".to_string());
            }
        }
        if !allowed_hosts.is_empty() || want_research_micro {
            push_unique(&mut use_plugins, "net/host-allowlist".to_string());
        }
        if want_db_readonly {
            push_unique(&mut use_plugins, "db/readonly".to_string());
        }
        if initial_phase.is_some() {
            push_unique(&mut use_plugins, "flow/phase-gate".to_string());
        }
        if !lock_scopes.is_empty() {
            push_unique(&mut use_plugins, "flow/scope-lock".to_string());
        }
        if max_modified_files.is_some() {
            push_unique(&mut use_plugins, "flow/blast-radius".to_string());
        }
        if max_consecutive_same_file_writes.is_some() {
            push_unique(&mut use_plugins, "flow/anti-loop".to_string());
        }
        push_unique(&mut use_plugins, "guard/step-budget".to_string());
        explanations.insert(
            0,
            DraftExplanation {
                intent: "Zero-opinion composable microkernel plugins (`use:`)".to_string(),
                rule: format!("use: [{}]", use_plugins.join(", ")),
                theorem: "microTrace_projects_to_slot + composedTrace_lifts_slot_trace".to_string(),
            },
        );
    } else {
        // Choose optimal Layer-1 official preset(s) respecting Lean 4 monotonic hardening lattice!
        let exceeds_preset_steps = max_steps.map(|n| n > 100).unwrap_or(false);
        let exceeds_coding_file_caps = max_modified_files.map(|n| n > 25).unwrap_or(false)
            || max_consecutive_same_file_writes
                .map(|n| n > 6)
                .unwrap_or(false);
        let exceeds_ops_caps = max_steps.map(|n| n > 30).unwrap_or(false)
            || max_modified_files.map(|n| n > 5).unwrap_or(false)
            || max_consecutive_same_file_writes
                .map(|n| n > 3)
                .unwrap_or(false);

        if exceeds_preset_steps {
            notes.push(
                "Using standalone policy mode (inherit_defaults) without preset 'extends:' because \
                 requested max_steps exceeds official preset cap (100); all Lean 4 core invariants remain enforced."
                    .to_string(),
            );
            if want_db_readonly && seen_rule_ids.insert("db-readonly-deny-mutations".to_string()) {
                custom_rules.push(DraftRule {
                    id: "db-readonly-deny-mutations".to_string(),
                    action: "sql_query".to_string(),
                    predicate_key: "sql_destructive".to_string(),
                    predicate_val: "true".to_string(),
                    effect: "deny".to_string(),
                    message: "Database is in strict read-only mode: all mutating/DDL SQL statements are forbidden.".to_string(),
                    hint: "Run a read-only SELECT query instead.".to_string(),
                });
                explanations.push(DraftExplanation {
                    intent: "Strict read-only database protection".to_string(),
                    rule: "rules[db-readonly-deny-mutations]: deny sql_query where sql_destructive=true".to_string(),
                    theorem: "custom_deny_rule_enforced".to_string(),
                });
            }
        } else if want_ops_strict && !exceeds_ops_caps {
            extends.push("ops/high-assurance@v1".to_string());
            explanations.insert(
                0,
                DraftExplanation {
                    intent: "High-assurance operations baseline".to_string(),
                    rule: "extends: [ops/high-assurance@v1]".to_string(),
                    theorem: "preset_ops_high_assurance_caps_steps + preset_ops_high_assurance_requires_write_approval".to_string(),
                },
            );
        } else if want_minimal || exceeds_coding_file_caps {
            extends.push("core/sandbox@v1".to_string());
            extends.push("core/anti-exfiltration@v1".to_string());
            if exceeds_coding_file_caps {
                notes.push(
                    "Selected core/sandbox@v1 + core/anti-exfiltration@v1 instead of coding/strict@v1 \
                     because your requested file/loop cap exceeds coding/strict defaults (25 files / 6 streak)."
                        .to_string(),
                );
            }
        } else {
            extends.push("coding/strict@v1".to_string());
            explanations.insert(
                0,
                DraftExplanation {
                    intent: "Verified coding safety baseline (default)".to_string(),
                    rule: "extends: [coding/strict@v1]".to_string(),
                    theorem: "preset_coding_strict_properties".to_string(),
                },
            );
        }

        if want_db_readonly && !exceeds_preset_steps {
            push_unique(&mut extends, "db/readonly@v1".to_string());
            explanations.push(DraftExplanation {
                intent: "Strict read-only database protection".to_string(),
                rule: "extends: [db/readonly@v1]".to_string(),
                theorem: "preset_db_readonly_blocks_all_destructive_sql".to_string(),
            });
        }
    }

    let mut plugins: Vec<String> = Vec::new();
    if want_finance_plugin {
        plugins.push("finance".to_string());
        explanations.push(DraftExplanation {
            intent: "Finance ledger dual-control requirement".to_string(),
            rule: "plugins: [finance]".to_string(),
            theorem: "finance_ledger_requires_dual_control".to_string(),
        });
    }

    // If user didn't specify any protect_paths (and isn't in pure research mode), auto-detect workspace defaults
    if protect_paths.is_empty() && !want_research_micro {
        let detected = detect_workspace_protect_paths(workspace);
        if !detected.is_empty() {
            notes.push(format!(
                "Auto-detected workspace immutable files: {}",
                detected.join(", ")
            ));
            for d in detected {
                push_unique(&mut protect_paths, d);
            }
        }
    }

    // Render clean ```agent-guard``` block
    let mut lines: Vec<String> = Vec::new();
    lines.push("```agent-guard".to_string());

    if !use_plugins.is_empty() {
        lines.push("use:".to_string());
        for p in &use_plugins {
            lines.push(format!("  - {p}"));
        }
    }
    if !extends.is_empty() {
        lines.push("extends:".to_string());
        for p in &extends {
            lines.push(format!("  - {p}"));
        }
    }
    if !plugins.is_empty() {
        lines.push("plugins:".to_string());
        for p in &plugins {
            lines.push(format!("  - {p}"));
        }
    }
    if !protect_paths.is_empty() {
        lines.push("protect_paths:".to_string());
        for p in &protect_paths {
            lines.push(format!("  - {p}"));
        }
    }
    if !lock_scopes.is_empty() {
        lines.push("lock_scope:".to_string());
        for s in &lock_scopes {
            lines.push(format!("  - {s}"));
        }
    }
    if !safe_commands.is_empty() {
        lines.push("safe_commands:".to_string());
        for c in &safe_commands {
            lines.push(format!("  - \"{c}\""));
        }
    }
    if !secret_names.is_empty() {
        lines.push("secret_names:".to_string());
        for s in &secret_names {
            lines.push(format!("  - {s}"));
        }
    }
    if !protected_branches.is_empty() {
        lines.push(format!("protected_branches: [{}]", protected_branches.join(", ")));
    }
    if !allowed_hosts.is_empty() {
        lines.push("allowed_hosts:".to_string());
        for h in &allowed_hosts {
            lines.push(format!("  - {h}"));
        }
    }
    if let Some(v) = require_read_before_write {
        lines.push(format!("require_read_before_write: {v}"));
    }
    if let Some(v) = require_tests_before_push {
        lines.push(format!("require_tests_before_push: {v}"));
    }
    if let Some(ph) = &initial_phase {
        lines.push(format!("initial_phase: {ph}"));
    }
    if let Some(n) = max_steps {
        lines.push(format!("max_steps: {n}"));
    }
    if let Some(n) = max_modified_files {
        lines.push(format!("max_modified_files: {n}"));
    }
    if let Some(n) = max_consecutive_same_file_writes {
        lines.push(format!("max_consecutive_same_file_writes: {n}"));
    }

    if !custom_rules.is_empty() {
        lines.push("rules:".to_string());
        for r in &custom_rules {
            lines.push(format!("  - id: {}", r.id));
            lines.push("    when:".to_string());
            lines.push(format!("      action: {}", r.action));
            lines.push(format!("      {}: {}", r.predicate_key, r.predicate_val));
            lines.push(format!("    effect: {}", r.effect));
            lines.push(format!("    message: \"{}\"", r.message));
            lines.push(format!("    hint: \"{}\"", r.hint));
        }
    }

    lines.push("```".to_string());
    let guard_block = format!("{}\n", lines.join("\n"));

    let markdown = format!(
        "# Project Agent Rules (`AGENTS.md`)\n\n\
> Auto-formalized by `agent-guard-proxy draft` and verified by the Lean 4 policy kernel.\n\n\
{guard_block}"
    );

    DraftResult {
        guard_block,
        markdown,
        explanations,
        notes,
    }
}

/// Prints a precision-crafted prompt for any external LLM (Claude / GPT / Gemini) to translate
/// arbitrarily complex business requirements into an `AGENTS.md` ```agent-guard``` contract,
/// which the user then verifies fail-closed with `agent-guard-proxy check-policy`.
pub fn print_llm_draft_prompt(requirements: &str) {
    println!(
        r#"=== Copy this prompt to Claude / GPT / Gemini, then verify with `agent-guard-proxy check-policy` ===

You are authoring a LeanAgentGuard policy contract for `AGENTS.md`.
Output ONLY a single fenced ```` ```agent-guard ... ``` ```` block (no explanations) using ONLY the valid keys below:

Top-level keys:
- `extends`: list from [core/sandbox@v1, core/anti-exfiltration@v1, coding/strict@v1, db/readonly@v1, ops/high-assurance@v1]
  (Note: official presets cap max_steps <= 100, coding/strict caps max_modified_files <= 25 and max_consecutive_same_file_writes <= 6; omit `extends` if higher limits are explicitly requested.)
- `protect_paths`: list of workspace-relative immutable directories/files (reads allowed, writes/deletes blocked)
- `lock_scope`: list of workspace-relative directories/files restricting all edits/deletes
- `safe_commands`: list of clean local build/test prefixes (e.g. "cargo check", "cargo test", "pytest"; never shells/interpreters/curl/rm)
- `secret_names`: list of secret filenames that taint the session on read (blocks all future HTTP egress)
- `protected_branches`: list of git branches requiring verified tests before push
- `allowed_hosts`: list of bare lowercase hostnames (no https://, no paths)
- `require_read_before_write`: true | false
- `require_tests_before_push`: true | false
- `initial_phase`: unrestricted | explore | implement | verify | release
- `max_steps`: positive integer
- `max_modified_files`: non-negative integer (0 = unlimited)
- `max_consecutive_same_file_writes`: non-negative integer (0 = unlimited)
- `plugins`: list (optional compiled Lean 4 plugins, e.g. [finance])
- `rules`: list of declarative Deny-Override rules:
    - id: <unique-kebab-case-id>
      when:
        action: any | fs_read | fs_write | fs_delete | git_read | git_push | http_request | sql_query
        # Optional AND predicates:
        # path_prefix, path_ext, branch, branch_prefix, force_push (bool),
        # host, http_method, table, table_prefix, sql_destructive (bool),
        # state_tainted (bool), state_tests_passed (bool), min_step_count (int)
      effect: deny | require_approval
      message: "<clear reason>"
      hint: "<concrete repair hint>"

User requirements to formalize:
---
{requirements}
---

After saving the generated block into AGENTS.md, run:
  agent-guard-proxy check-policy
so the compiled Lean 4 kernel mathematically checks syntax, monotonic hardening, and static invariants."#
    );
}

/// Full natural-language drafting + automatic 2-stage Fail-Closed Rust & Lean 4 self-check pipeline!
pub fn run_draft_and_verify(
    input_text: &str,
    workspace: &Path,
    kernel_bin: &Path,
    out_path: Option<&Path>,
    append: bool,
) -> Result<(), String> {
    if input_text.trim().is_empty() {
        return Err(
            "empty natural-language input. Example:\n  \
             agent-guard-proxy draft \"禁止改 migrations 和 billing，先读后写，禁止删除 .sql 文件，查 prod_ 表需要审批，最多改 10 个文件，同一文件连续改超过 4 次熔断，只允许访问 api.github.com\""
                .to_string(),
        );
    }

    let draft = draft_policy_from_nl(input_text, workspace);

    println!("=== LeanAgentGuard Natural-Language Auto-Formalizer ===");
    println!("Workspace : {}\n", workspace.display());

    println!("--- 1. Detected Intent -> Formal Rule -> Proven Lean 4 Theorem ---");
    for (idx, item) in draft.explanations.iter().enumerate() {
        println!("  {}. Intent  : {}", idx + 1, item.intent);
        println!("     Rule    : {}", item.rule);
        println!("     Theorem : {}", item.theorem);
    }
    for note in &draft.notes {
        println!("  [NOTE] {note}");
    }

    println!("\n--- 2. Generated AGENTS.md Contract ---\n{}", draft.guard_block);

    // Stage 1: Fail-closed Rust AGENTS.md compiler verification
    let compiled = compile_agents_md_str(&draft.markdown, workspace, None, true)
        .map_err(|e| format!("self-check Stage 1 (Rust AGENTS.md parser) FAILED: {e}"))?;

    // Stage 2: Compiled Lean 4 kernel resolution + monotonic hardening + static auditPolicy!
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (ok, resolved, findings, err) = kernel.compile_policy(&compiled.policy)?;

    println!("--- 3. Automatic Lean 4 Kernel Self-Check ---");
    println!(
        "  [PASS] Stage 1: Fail-closed AGENTS.md parser OK (blocks={}, extends={:?}, custom_rules={})",
        compiled.block_count,
        compiled.policy.extends,
        compiled.policy.custom_rules.len()
    );

    if let Some(e) = &err {
        println!("  [FAIL] Stage 2: Lean 4 kernel rejected policy: {e}");
    }
    for f in &findings {
        println!(
            "  [{}] ({}) {}",
            f.severity.to_uppercase(),
            f.code,
            f.message
        );
    }

    if !ok {
        return Err(format!(
            "self-check Stage 2 (Lean 4 kernel compilePolicy/auditPolicy) FAILED (refusing to write file): {}",
            err.unwrap_or_else(|| "see audit findings above".to_string())
        ));
    }

    if let Some(rp) = &resolved {
        println!(
            "  [PASS] Stage 2: Lean 4 kernel verified (phase={}, maxSteps={}, maxModifiedFiles={}, maxSameFileStreak={}, protectedPaths={}, totalRules={}, {} finding(s))",
            rp["initialPhase"].as_str().unwrap_or("unrestricted"),
            rp["maxSteps"],
            rp["maxModifiedFiles"],
            rp["maxConsecutiveSameFileWrites"],
            rp["protectedPaths"].as_array().map(|a| a.len()).unwrap_or(0),
            rp["customRules"].as_array().map(|a| a.len()).unwrap_or(0),
            findings.len()
        );
    }
    println!("  VERDICT: PASS (100% mathematically consistent & Lean-4 verified)");

    // Optional file write ONLY after both self-check stages pass!
    if out_path.is_some() || append {
        let target: PathBuf = match out_path {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => workspace.join(p),
            None => workspace.join("AGENTS.md"),
        };

        if target.exists() && !append {
            println!(
                "\n[SAFE] '{}' already exists (NOT overwritten). Pass '--append' to append or '--out <NEW_FILE>' to create a separate file.",
                target.display()
            );
            return Ok(());
        }

        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating parent dir '{}': {e}", parent.display()))?;
        }

        if target.exists() && append {
            let mut existing = std::fs::read_to_string(&target)
                .map_err(|e| format!("failed reading '{}': {e}", target.display()))?;
            if !existing.ends_with('\n') {
                existing.push('\n');
            }
            existing.push('\n');
            existing.push_str(&draft.guard_block);
            std::fs::write(&target, existing)
                .map_err(|e| format!("failed appending '{}': {e}", target.display()))?;
            println!("\nAppended Lean-verified rule block to '{}'.", target.display());
        } else {
            std::fs::write(&target, &draft.markdown)
                .map_err(|e| format!("failed writing '{}': {e}", target.display()))?;
            println!("\nWrote Lean-verified AGENTS.md to '{}'.", target.display());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chinese_nl_draft_extracts_all_rules_and_compiles() {
        let prompt = "探索阶段只能读代码，锁定只改 src/auth 和 tests/auth，禁止改 migrations 和 billing，\
                      允许运行 cargo check 和 cargo test，先读后写，测试通过才能推 main，禁止删除 .sql 文件，禁止 HTTP POST，\
                      查 prod_ 表需要审批，推 release/ 分支需要审批，数据库只读，\
                      最多 80 步，最多改 10 个文件，同一文件连续改超过 4 次熔断，\
                      只允许访问 api.github.com 和 docs.rs";
        let draft = draft_policy_from_nl(prompt, Path::new("/tmp"));

        assert!(draft.guard_block.contains("coding/strict@v1"));
        assert!(draft.guard_block.contains("db/readonly@v1"));
        assert!(draft.guard_block.contains("initial_phase: explore"));
        assert!(draft.guard_block.contains("  - src/auth"));
        assert!(draft.guard_block.contains("  - tests/auth"));
        assert!(draft.guard_block.contains("  - migrations"));
        assert!(draft.guard_block.contains("  - billing"));
        assert!(draft.guard_block.contains("\"cargo check\""));
        assert!(draft.guard_block.contains("\"cargo test\""));
        assert!(!draft.guard_block.contains("\"go test\""));
        assert!(draft.guard_block.contains("max_steps: 80"));
        assert!(draft.guard_block.contains("max_modified_files: 10"));
        assert!(draft.guard_block.contains("max_consecutive_same_file_writes: 4"));
        assert!(draft.guard_block.contains("  - api.github.com"));
        assert!(draft.guard_block.contains("  - docs.rs"));
        assert!(draft.guard_block.contains("id: no-delete-sql"));
        assert!(draft.guard_block.contains("id: no-http-post"));
        assert!(draft.guard_block.contains("id: prod-table-approval"));
        assert!(draft.guard_block.contains("id: release-branch-approval"));

        // Must pass strict fail-closed AGENTS.md compiler!
        let compiled =
            compile_agents_md_str(&draft.markdown, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(compiled.policy.initial_phase.as_deref(), Some("explore"));
        assert_eq!(compiled.policy.initial_locked_scopes.len(), 2);
        assert_eq!(compiled.policy.max_steps, Some(80));
        assert_eq!(compiled.policy.max_modified_files, Some(10));
        assert_eq!(compiled.policy.max_consecutive_same_file_writes, Some(4));
        assert_eq!(compiled.policy.custom_rules.len(), 4);
    }

    #[test]
    fn test_english_nl_draft_and_monotonic_preset_downgrade() {
        let prompt = "Do not modify migrations or Cargo.lock. Lock scope to src/auth. \
                      Start in explore phase. Max 150 steps, max 30 modified files. \
                      Never delete .tf files. Only allow hosts api.github.com.";
        let draft = draft_policy_from_nl(prompt, Path::new("/tmp"));

        // Because 150 > 100 (all official presets cap maxSteps at 100), drafter emits standalone
        // mode so Lean 4 monotonic hardening will PASS cleanly!
        assert!(!draft.guard_block.contains("extends:"));
        assert!(draft.guard_block.contains("id: no-delete-tf"));
        assert!(draft.guard_block.contains("max_steps: 150"));
        assert!(draft.guard_block.contains("max_modified_files: 30"));

        let compiled =
            compile_agents_md_str(&draft.markdown, Path::new("/tmp"), None, true).unwrap();
        assert_eq!(compiled.policy.max_steps, Some(150));
        assert_eq!(compiled.policy.max_modified_files, Some(30));

        // When max_steps <= 100 but max_modified_files > 25, drafter selects core/sandbox + core/anti-exfiltration.
        let p2 = "Max 90 steps, max 30 modified files, only allow hosts api.github.com.";
        let d2 = draft_policy_from_nl(p2, Path::new("/tmp"));
        assert!(d2.guard_block.contains("core/sandbox@v1"));
        assert!(!d2.guard_block.contains("coding/strict@v1"));
    }

    #[test]
    fn test_pure_microkernel_research_agent_draft() {
        let prompt = "联网调研模式，只允许访问 docs.rs 和 api.github.com，数据库只读，最多 60 步";
        let draft = draft_policy_from_nl(prompt, Path::new("/tmp"));
        assert!(draft.guard_block.contains("use:"));
        assert!(draft.guard_block.contains("net/host-allowlist"));
        assert!(draft.guard_block.contains("db/readonly"));
        assert!(draft.guard_block.contains("guard/step-budget"));
        assert!(!draft.guard_block.contains("net/secret-taint"));
        assert!(!draft.guard_block.contains("coding/test-before-push"));

        let compiled =
            compile_agents_md_str(&draft.markdown, Path::new("/tmp"), None, true).unwrap();
        assert!(!compiled.policy.use_plugins.is_empty());
        assert_eq!(compiled.policy.max_steps, Some(60));
    }
}
