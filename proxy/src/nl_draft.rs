use crate::agents_md::compile_agents_md_str;
use crate::canonicalizer::extract_http_host;
use crate::cli_ux::detect_workspace_protect_paths;
use crate::http_mcp::parse_raw_http_response;
use crate::kernel_client::KernelClient;
use crate::protocol;
use crate::safe_exec::validate_safe_command_prefix;
use crate::tool_discovery;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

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
#[allow(dead_code)]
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
#[allow(dead_code)]
pub fn print_llm_draft_prompt(requirements: &str) {
    println!(
        r#"=== Copy this prompt to Claude / GPT / Gemini, then verify with `agent-guard-proxy check-policy` ===

You are authoring a Agents.lean policy contract for `AGENTS.md`.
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
#[allow(dead_code)]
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

    println!("=== Agents.lean Natural-Language Auto-Formalizer ===");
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

/// Returns true when natural-language input references universal protocol / browser / WorkAgent /
/// obligation / spend-budget / TTL concepts that map directly to ```` ```agent-protocol ````.
#[allow(dead_code)]
pub fn should_auto_protocol(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    contains_any(
        &low,
        &[
            "新开页面",
            "新建页面",
            "浏览器",
            "标签页",
            "关闭页面",
            "关掉页面",
            "结束前",
            "停止前",
            "草稿",
            "发邮件",
            "总消费",
            "消费上限",
            "花费上限",
            "预算上限",
            "有效期",
            "new_page",
            "close_page",
            "own-page",
            "close-own-pages",
            "browser",
            "create_draft",
            "send_email",
            "draft before send",
            "spend limit",
            "spend cap",
            "obligate",
            "before stop",
            "before stopping",
            "before finishing",
            "agent-protocol",
            "ttl",
        ],
    )
}

/// Deterministically compile CN/EN natural-language rules directly into a verified
/// ```` ```agent-protocol ```` contract (Universal Formal Protocol for Coding, Browser & WorkAgents).
pub fn draft_protocol_from_nl(text: &str, workspace: &Path) -> DraftResult {
    let clauses = split_clauses(text);
    let mut presets: Vec<String> = Vec::new();
    let mut custom_blocks: Vec<String> = Vec::new();
    let mut explanations: Vec<DraftExplanation> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut wait_approval_secs: Option<u64> = None;

    for clause in &clauses {
        let low = clause.to_ascii_lowercase();
        let tokens = extract_ascii_tokens(clause);

        // 1. Browser: must open own page (`browser/own-page`)
        if contains_any(
            &low,
            &[
                "新开页面",
                "新建页面",
                "自己开的页面",
                "浏览器新开",
                "browser/own-page",
                "own-page",
                "new_page",
                "open a new page",
                "open new page",
                "own browser page",
            ],
        ) {
            push_unique(&mut presets, "browser/own-page".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: browser/own-page (new_page -> navigate/click/fill/type_text bound by pageId)".to_string(),
                theorem: "browser_own_page_holds + checkFast_eq_allowed".to_string(),
            });
        }

        // 2. Browser: must close own pages before stopping (`browser/close-own-pages`)
        if contains_any(
            &low,
            &[
                "关闭页面",
                "关掉页面",
                "关闭标签页",
                "关掉标签页",
                "清理页面",
                "browser/close-own-pages",
                "close-own-pages",
                "close_page",
                "close own page",
                "close all page",
                "close tabs before",
            ],
        ) {
            push_unique(&mut presets, "browser/close-own-pages".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: browser/close-own-pages (obligate new_page -> fulfill close_page before $lifecycle:stop)".to_string(),
                theorem: "obligate_bound_blocks_unfulfilled".to_string(),
            });
        }

        // 3. Coding: read before edit (`coding/read-before-edit`)
        if contains_any(
            &low,
            &[
                "先读后写",
                "先读再写",
                "先看再改",
                "改之前先读",
                "禁止盲写",
                "read before edit",
                "read before write",
                "read-before-edit",
                "no blind write",
            ],
        ) {
            push_unique(&mut presets, "coding/read-before-edit".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: coding/read-before-edit (Read(path) before Edit/MultiEdit/Write(path))".to_string(),
                theorem: "read_before_edit_holds".to_string(),
            });
        }

        // 4. Coding: test before stop (`coding/test-before-stop`)
        if contains_any(
            &low,
            &[
                "结束前测试",
                "结束前必须测试",
                "结束前跑测试",
                "结束前必须跑测试",
                "停止前测试",
                "改完必须测试",
                "coding/test-before-stop",
                "test-before-stop",
                "test before stop",
                "tests before stop",
                "test before finishing",
                "run tests before finishing",
            ],
        ) {
            push_unique(&mut presets, "coding/test-before-stop".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: coding/test-before-stop (obligate Edit/Write -> fulfill $host:test_pass before $lifecycle:stop)".to_string(),
                theorem: "obligate_blocks_unfulfilled".to_string(),
            });
        }

        // 5. Coding: test before push (`coding/test-before-push` or `coding/fresh-test-before-push`)
        if contains_any(
            &low,
            &[
                "先测后推",
                "测试通过才能推",
                "测试通过后才能推",
                "推之前测试",
                "test before push",
                "tests before push",
                "test-before-push",
                "fresh-test-before-push",
            ],
        ) {
            let want_fresh = contains_any(&low, &["新鲜", "有效期", "fresh", "ttl", "分钟", "秒", "min", "sec"]);
            let pid = if want_fresh {
                "coding/fresh-test-before-push"
            } else {
                "coding/test-before-push"
            };
            push_unique(&mut presets, pid.to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: format!("presets: {pid}"),
                theorem: "requireSince_blocks_without_evidence".to_string(),
            });
        }

        // 6. Secret taint isolation (`net/secret-taint`)
        if contains_any(
            &low,
            &[
                "读密钥",
                "读 .env",
                "读.env",
                "防泄露",
                "密钥污染",
                "secret-taint",
                "secret taint",
                "no exfiltration",
                "block outbound after",
            ],
        ) {
            push_unique(&mut presets, "net/secret-taint".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: net/secret-taint (after Read(.env/keys) forbid outbound egress)".to_string(),
                theorem: "forbidAfter_blocks_while_tainted".to_string(),
            });
        }

        // 7. WorkAgent: draft before send (`work/draft-before-send`)
        if contains_any(
            &low,
            &[
                "先草稿",
                "先建草稿",
                "先写草稿",
                "发邮件",
                "draft-before-send",
                "draft before send",
                "create_draft",
                "send_email",
            ],
        ) {
            push_unique(&mut presets, "work/draft-before-send".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: work/draft-before-send (create_draft -> send_email bound by draftId, consume_once)".to_string(),
                theorem: "requireSince_blocks_without_evidence".to_string(),
            });
        }

        // 8. WorkAgent: human approval / verifier gate (`work/verifier-gate`)
        if contains_any(
            &low,
            &[
                "人工审批",
                "人工确认",
                "需要审批",
                "复核",
                "verifier-gate",
                "verifier gate",
                "human approval",
                "require approval",
            ],
        ) {
            push_unique(&mut presets, "work/verifier-gate".to_string());
            wait_approval_secs.get_or_insert(60);
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: work/verifier-gate + wait_approval_secs: 60".to_string(),
                theorem: "requireSince_blocks_without_evidence".to_string(),
            });
        }

        // 9. WorkAgent: cumulative spend cap (`sum_of amount` or `work/spend-limit`)
        if contains_any(
            &low,
            &[
                "总消费",
                "消费上限",
                "花费上限",
                "金额上限",
                "预算上限",
                "spend limit",
                "spend cap",
                "spend-limit",
                "budget cap",
                "max spend",
            ],
        ) {
            if let Some(cap) = extract_first_positive_int(clause) {
                let id = "session-spend-cap".to_string();
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  limit: transfer_funds, charge, spend, purchase\n  max: {cap}\n  mode: sum_of amount\n  reset_by: $host:reset_budget\n  message: \"Cumulative session spend cannot exceed {cap}.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("limit[{id}]: sum_of amount <= {cap}"),
                        theorem: "limit_sumOf_blocks_at_cap".to_string(),
                    });
                }
            } else {
                push_unique(&mut presets, "work/spend-limit".to_string());
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "presets: work/spend-limit (sum_of amount <= 10000)".to_string(),
                    theorem: "limit_sumOf_blocks_at_cap".to_string(),
                });
            }
        }

        // 10. Anti-loop / consecutive same-file writes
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
                "anti-loop",
                "circuit breaker",
            ],
        ) {
            if let Some(n) = extract_first_positive_int(clause) {
                let id = "anti-edit-loop".to_string();
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  limit: Edit, MultiEdit, Write\n  max: {n}\n  mode: consecutive_same path\n  reset_by: $host:reset_loop\n  message: \"Consecutive edits to the same file capped at {n}; review before continuing.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("limit[{id}]: consecutive_same path <= {n}"),
                        theorem: "limit_blocks_at_cap".to_string(),
                    });
                }
            } else {
                push_unique(&mut presets, "coding/anti-loop".to_string());
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "presets: coding/anti-loop".to_string(),
                    theorem: "limit_blocks_at_cap".to_string(),
                });
            }
        }
        // 11. Blast-radius: distinct files cap
        else if contains_any(&low, &["个文件", "文件", "files", "blast radius", "blast-radius"])
            && contains_any(&low, &["最多", "不超过", "上限", "max", "at most", "limit", "cap"])
        {
            if let Some(n) = extract_first_positive_int(clause) {
                let id = "blast-radius-files".to_string();
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  limit: Edit, MultiEdit, Write\n  max: {n}\n  mode: distinct_by path\n  message: \"At most {n} distinct files may be modified per session.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("limit[{id}]: distinct_by path <= {n}"),
                        theorem: "limit_blocks_at_cap".to_string(),
                    });
                }
            } else {
                push_unique(&mut presets, "coding/blast-radius".to_string());
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "presets: coding/blast-radius".to_string(),
                    theorem: "limit_blocks_at_cap".to_string(),
                });
            }
        }

        // 12. "Before editing <A> read <B>" / "改 <A> 前先看 <B>"
        if contains_any(&low, &["前先看", "前先读", "前必须读", "before editing", "before modifying"]) {
            let path_toks: Vec<String> = tokens
                .iter()
                .filter(|t| looks_like_path(t))
                .map(|t| t.trim_end_matches('/').to_string())
                .collect();
            if path_toks.len() >= 2 {
                let target_p = &path_toks[0];
                let doc_p = &path_toks[1];
                let id = format!("read-spec-before-{}", slugify(target_p));
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  before: Edit, MultiEdit, Write\n  when: this.arg.path starts_with \"{target_p}\"\n  require: Read\n  where: earlier.arg.path == \"{doc_p}\"\n  message: \"Read '{doc_p}' before modifying '{target_p}'.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("requireSince[{id}]: Read('{doc_p}') before Edit('{target_p}')"),
                        theorem: "requireSince_blocks_without_evidence".to_string(),
                    });
                }
            }
        }

        // 13. Protected paths (`禁止改 X`, `never modify X`)
        if contains_any(
            &low,
            &[
                "禁止改",
                "禁止修改",
                "不要改",
                "不能改",
                "不可修改",
                "never modify",
                "never edit",
                "do not modify",
                "don't modify",
                "protect",
                "immutable",
            ],
        ) && !contains_any(&low, &["只允许改", "只能改", "最多改", "连续"])
        {
            for tok in &tokens {
                if looks_like_path(tok) {
                    let clean = tok.trim_end_matches('/').to_string();
                    let id = format!("protect-{}", slugify(&clean));
                    if !slugify(&clean).is_empty() && seen_ids.insert(id.clone()) {
                        custom_blocks.push(format!(
                            "- id: {id}\n  deny: Edit, MultiEdit, Write, Delete\n  when: this.arg.path starts_with \"{clean}\"\n  message: \"'{clean}' is immutable and protected by AGENTS.md.\""
                        ));
                        explanations.push(DraftExplanation {
                            intent: clause.clone(),
                            rule: format!("deny[{id}]: block edits under '{clean}'"),
                            theorem: "deny_blocks_matching".to_string(),
                        });
                    }
                }
            }
        }

        // 14. Arbitrary-domain generic tool rules (works for ANY MCP / Coding / Browser / WorkAgent tool!)
        let tool_toks = extract_tool_tokens(clause);

        // 14a. Generic prerequisite: `调用 A 前必须先调用 B` / `before A require B` / `require B before A`
        if tool_toks.len() >= 2
            && !contains_any(&low, &["改", "编辑", "before editing", "before modifying"])
        {
            if let Some((target_tool, need_tool)) = split_generic_before_require(clause) {
                let id = format!(
                    "require-{}-before-{}",
                    slugify(&need_tool),
                    slugify(&target_tool)
                );
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  before: {target_tool}\n  require: {need_tool}\n  message: \"Must call '{need_tool}' before '{target_tool}'.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("requireSince[{id}]: {need_tool} before {target_tool}"),
                        theorem: "requireSince_blocks_without_evidence".to_string(),
                    });
                }
            }
        }

        // 14b. Generic causal prohibition: `调用 A 后禁止调用 B` / `after A forbid B`
        if tool_toks.len() >= 2 {
            if let Some((trig_tool, forb_tool)) = split_generic_after_forbid(clause) {
                let id = format!(
                    "forbid-{}-after-{}",
                    slugify(&forb_tool),
                    slugify(&trig_tool)
                );
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  after: {trig_tool}\n  forbid: {forb_tool}\n  message: \"Calling '{forb_tool}' is forbidden after '{trig_tool}'.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("forbidAfter[{id}]: after {trig_tool} forbid {forb_tool}"),
                        theorem: "forbidAfter_blocks_while_tainted".to_string(),
                    });
                }
            }
        }

        // 14c. Generic Stop-Gate obligation: `调用 A 后结束前必须调用 B` / `obligate A fulfill B` / `结束前必须调用 B`
        if !tool_toks.is_empty()
            && !contains_any(&low, &["关闭页面", "关掉页面", "跑测试", "test-before-stop", "close-own-pages"])
            && contains_any(
                &low,
                &[
                    "结束前必须",
                    "停止前必须",
                    "结束前须",
                    "before stop",
                    "before stopping",
                    "before finishing",
                    "obligate",
                ],
            )
        {
            let (trig, ful) = if tool_toks.len() >= 2
                && contains_any(&low, &["后", "after", "obligate"])
            {
                (tool_toks[0].clone(), tool_toks[1].clone())
            } else {
                ("*".to_string(), tool_toks[0].clone())
            };
            let id = format!("obligate-{}-before-stop", slugify(&ful));
            if !slugify(&ful).is_empty() && seen_ids.insert(id.clone()) {
                custom_blocks.push(format!(
                    "- id: {id}\n  obligate: {trig}\n  fulfill: {ful}\n  before_gate: $lifecycle:stop\n  message: \"Must call '{ful}' before ending the session.\""
                ));
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: format!("obligate[{id}]: after {trig} fulfill {ful} before $lifecycle:stop"),
                    theorem: "obligate_blocks_unfulfilled".to_string(),
                });
            }
        }

        // 14d. Generic tool call quota: `最多调用 A N 次` / `limit A to N` / `at most N A`
        if !tool_toks.is_empty()
            && !contains_any(
                &low,
                &["文件", "files", "消费", "花费", "预算", "spend", "budget", "连续", "consecutive"],
            )
            && contains_any(
                &low,
                &["最多调用", "最多执行", "最多运行", "不超过", "limit ", "at most ", "max "],
            )
        {
            if let Some(n) = extract_first_positive_int(clause) {
                let target_tool = &tool_toks[0];
                let id = format!("limit-{}", slugify(target_tool));
                if !slugify(target_tool).is_empty() && seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  limit: {target_tool}\n  max: {n}\n  mode: total\n  message: \"Tool '{target_tool}' can be called at most {n} time(s) per session.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("limit[{id}]: {target_tool} <= {n} (total)"),
                        theorem: "limit_blocks_at_cap".to_string(),
                    });
                }
            }
        }

        // 14e. Generic direct tool deny (supports tool globs like `slack_*`, `*_delete`!)
        if !tool_toks.is_empty()
            && !contains_any(&low, &["后禁止", "after "])
            && contains_any(
                &low,
                &[
                    "禁止调用",
                    "禁止执行",
                    "禁止运行",
                    "禁止使用",
                    "严禁调用",
                    "不能调用",
                    "不可调用",
                    "不得调用",
                    "不要调用",
                    "deny ",
                    "forbid ",
                    "disallow ",
                    "never call ",
                    "never run ",
                    "block tool ",
                ],
            )
        {
            let filtered: Vec<String> = tool_toks
                .iter()
                .filter(|t| !looks_like_path(t) || t.contains('*'))
                .cloned()
                .collect();
            if !filtered.is_empty() {
                let id = format!("deny-{}", slugify(&filtered[0]));
                let list = filtered.join(", ");
                if !slugify(&filtered[0]).is_empty() && seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  deny: {list}\n  message: \"Tool(s) '{list}' are forbidden by AGENTS.md.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("deny[{id}]: block tool(s) [{list}]"),
                        theorem: "deny_blocks_matching".to_string(),
                    });
                }
            }
        }
    }

    if presets.is_empty() && custom_blocks.is_empty() {
        presets.push("coding/read-before-edit".to_string());
        presets.push("coding/test-before-stop".to_string());
        notes.push(
            "No specific protocol keywords matched; defaulted to coding/read-before-edit + coding/test-before-stop. Use `--llm` for complex arbitrary-domain prose."
                .to_string(),
        );
    }

    // Check against cached discovered agent tools (if any) to give instant visibility!
    let catalog = tool_discovery::load_catalog(workspace);
    if !catalog.tools.is_empty() {
        notes.push(format!(
            "Workspace has {} discovered real agent tool(s) cached; mismatch check will run automatically.",
            catalog.tools.len()
        ));
    }

    let mut lines = Vec::new();
    lines.push("```agent-protocol".to_string());
    lines.push("context_anchor: true".to_string());
    if let Some(w) = wait_approval_secs {
        lines.push(format!("wait_approval_secs: {w}"));
    }
    if !presets.is_empty() {
        lines.push(format!("presets: [{}]", presets.join(", ")));
    }
    for blk in &custom_blocks {
        lines.push(String::new());
        lines.push(blk.clone());
    }
    lines.push("```".to_string());
    let guard_block = format!("{}\n", lines.join("\n"));

    let markdown = format!(
        "# Project Agent Protocol (`AGENTS.md`)\n\n\
> Auto-formalized by `agents-lean draft` and verified by the Lean 4 universal protocol kernel.\n\n\
{guard_block}"
    );

    DraftResult {
        guard_block,
        markdown,
        explanations,
        notes,
    }
}

/// Extract ASCII tool-name / glob tokens (`deploy_k8s`, `slack_*`, `$host:approve`, `Read`)
/// while ignoring English glue words and bare numbers.
fn extract_tool_tokens(clause: &str) -> Vec<String> {
    const STOP: &[&str] = &[
        "a", "an", "the", "to", "of", "in", "on", "at", "by", "for", "from", "with", "and", "or",
        "not", "no", "is", "are", "be", "do", "does", "don't", "dont", "must", "should", "can",
        "cannot", "never", "always", "only", "before", "after", "then", "first", "require",
        "requires", "requiring", "need", "needs", "forbid", "forbids", "deny", "denies", "block",
        "blocks", "disallow", "obligate", "fulfill", "limit", "max", "most", "times", "time",
        "once", "stop", "stopping", "finish", "finishing", "end", "session", "tool", "tools",
        "call", "calling", "run", "running", "use", "using", "execute", "executing", "invoke",
        "all", "any", "per", "rule", "rules", "agent", "agents", "please",
    ];
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        let cleaned = cur.trim_matches(|c: char| matches!(c, ':' | '`' | '.' | '-'));
        if !cleaned.is_empty() {
            let low = cleaned.to_ascii_lowercase();
            let is_num = cleaned.chars().all(|c| c.is_ascii_digit());
            let has_alpha = cleaned.chars().any(|c| c.is_ascii_alphabetic()) || cleaned == "*";
            if !is_num
                && has_alpha
                && !STOP.contains(&low.as_str())
                && !cleaned.contains('/')
            {
                out.push(cleaned.to_string());
            }
        }
        cur.clear();
    };
    for ch in clause.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '*' | ':' | '$' | '.') {
            cur.push(ch);
        } else if !cur.is_empty() {
            flush(&mut cur, &mut tokens);
        }
    }
    if !cur.is_empty() {
        flush(&mut cur, &mut tokens);
    }
    tokens
}

fn split_generic_before_require(clause: &str) -> Option<(String, String)> {
    let low = clause.to_ascii_lowercase();
    if let Some(pos) = clause.find('前') {
        let lhs = extract_tool_tokens(&clause[..pos]);
        let rhs = extract_tool_tokens(&clause[pos + '前'.len_utf8()..]);
        if !lhs.is_empty()
            && !rhs.is_empty()
            && contains_any(&low, &["先", "必须", "须", "require", "call"])
        {
            return Some((lhs[0].clone(), rhs[0].clone()));
        }
    }
    if let Some(bi) = low.find("before ") {
        let rest = &clause[bi + "before ".len()..];
        let rest_low = rest.to_ascii_lowercase();
        for sep in [" require ", " must call ", " must run ", " must ", " call ", " run "] {
            if let Some(si) = rest_low.find(sep) {
                let lhs = extract_tool_tokens(&rest[..si]);
                let rhs = extract_tool_tokens(&rest[si + sep.len()..]);
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs[0].clone(), rhs[0].clone()));
                }
            }
        }
    }
    if let Some(ri) = low.find("require ") {
        let rest = &clause[ri + "require ".len()..];
        let rest_low = rest.to_ascii_lowercase();
        if let Some(bi) = rest_low.find(" before ") {
            let need = extract_tool_tokens(&rest[..bi]);
            let target = extract_tool_tokens(&rest[bi + " before ".len()..]);
            if !need.is_empty() && !target.is_empty() {
                return Some((target[0].clone(), need[0].clone()));
            }
        }
    }
    None
}

fn split_generic_after_forbid(clause: &str) -> Option<(String, String)> {
    let low = clause.to_ascii_lowercase();
    if let Some(pos) = clause.find('后') {
        let after_part = &clause[pos + '后'.len_utf8()..];
        let after_low = after_part.to_ascii_lowercase();
        if contains_any(&after_low, &["禁止", "严禁", "不能", "不可", "不得", "不要", "forbid", "deny", "block"]) {
            let lhs = extract_tool_tokens(&clause[..pos]);
            let rhs = extract_tool_tokens(after_part);
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs[0].clone(), rhs[0].clone()));
            }
        }
    }
    if let Some(ai) = low.find("after ") {
        let rest = &clause[ai + "after ".len()..];
        let rest_low = rest.to_ascii_lowercase();
        for sep in [" forbid ", " deny ", " block ", " never call ", " never run "] {
            if let Some(si) = rest_low.find(sep) {
                let lhs = extract_tool_tokens(&rest[..si]);
                let rhs = extract_tool_tokens(&rest[si + sep.len()..]);
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs[0].clone(), rhs[0].clone()));
                }
            }
        }
    }
    None
}

/// Natural-language drafting + automatic Lean 4 static audit (`protocolAudit`) + tool-catalog check
/// for Universal Formal Protocol (```` ```agent-protocol ````) contracts!
pub fn run_protocol_draft_and_verify(
    input_text: &str,
    workspace: &Path,
    kernel_bin: &Path,
    out_path: Option<&Path>,
    append: bool,
) -> Result<(), String> {
    if input_text.trim().is_empty() {
        return Err(
            "empty natural-language input. Example:\n  \
             agents-lean draft \"调用 deploy_k8s 前必须先调用 helm_diff，禁止调用 slack_*，浏览器必须新开页面操作\""
                .to_string(),
        );
    }

    let draft = draft_protocol_from_nl(input_text, workspace);

    println!("=== agents.lean Natural-Language Protocol Auto-Formalizer (```agent-protocol```) ===");
    println!("Workspace : {}\n", workspace.display());

    println!("--- 1. Detected Intent -> Formal Protocol Rule -> Proven Lean 4 Theorem ---");
    for (idx, item) in draft.explanations.iter().enumerate() {
        println!("  {}. Intent  : {}", idx + 1, item.intent);
        println!("     Rule    : {}", item.rule);
        println!("     Theorem : {}", item.theorem);
    }
    for note in &draft.notes {
        println!("  [NOTE] {note}");
    }

    println!("\n--- 2. Generated ```agent-protocol``` Contract ---\n{}", draft.guard_block);

    verify_and_optionally_write_protocol(
        &draft.markdown,
        &draft.guard_block,
        workspace,
        kernel_bin,
        out_path,
        append,
    )
}

fn verify_and_optionally_write_protocol(
    markdown: &str,
    guard_block: &str,
    workspace: &Path,
    kernel_bin: &Path,
    out_path: Option<&Path>,
    append: bool,
) -> Result<(), String> {
    // Stage 1: Fail-closed Rust protocol compiler verification
    let spec = protocol::compile_protocol_md(markdown, workspace, Path::new("AGENTS.md"))
        .map_err(|e| format!("self-check Stage 1 (agent-protocol parser) FAILED: {e}"))?
        .ok_or_else(|| "self-check Stage 1 produced empty agent-protocol block".to_string())?;

    // Stage 2: Compiled Lean 4 kernel static audit (`protocolAudit`)
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let audit = kernel.protocol_audit(&spec.presets, &spec.raw_rules)?;
    let ok = audit["ok"].as_bool().unwrap_or(false);
    let expanded_len = audit["rules"].as_array().map(|a| a.len()).unwrap_or(0);

    println!("--- 3. Automatic Lean 4 Universal Protocol Self-Check ---");
    println!(
        "  [PASS] Stage 1: Fail-closed agent-protocol parser OK (presets={:?}, custom_rules={})",
        spec.presets,
        spec.raw_rules.len()
    );
    if let Some(findings) = audit["findings"].as_array() {
        for f in findings {
            println!(
                "  [{}] ({}) {}: {}",
                f["severity"].as_str().unwrap_or("?").to_uppercase(),
                f["code"].as_str().unwrap_or("?"),
                f["ruleId"].as_str().unwrap_or(""),
                f["message"].as_str().unwrap_or("")
            );
        }
    }
    if !ok {
        return Err(format!(
            "self-check Stage 2 (Lean 4 protocolAudit) FAILED (refusing to write file): {}",
            audit["error"].as_str().unwrap_or("see findings above")
        ));
    }
    println!(
        "  [PASS] Stage 2: Lean 4 protocolAudit verified ({expanded_len} expanded rule(s), policyHash={}, 0 errors)",
        &spec.hash[..12.min(spec.hash.len())]
    );
    println!("  VERDICT: PASS (100% mathematically consistent & ready for O(1) FastState enforcement)");

    if out_path.is_some() || append {
        let target: PathBuf = match out_path {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => workspace.join(p),
            None => workspace.join("AGENTS.md"),
        };
        if target.exists() && !append {
            println!(
                "\n[SAFE] '{}' already exists (NOT overwritten). Pass '--append' or '--out <NEW_FILE>'.",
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
            existing.push_str(guard_block);
            std::fs::write(&target, existing)
                .map_err(|e| format!("failed appending '{}': {e}", target.display()))?;
            println!("\nAppended Lean-verified agent-protocol block to '{}'.", target.display());
        } else {
            std::fs::write(&target, markdown)
                .map_err(|e| format!("failed writing '{}': {e}", target.display()))?;
            println!("\nWrote Lean-verified AGENTS.md to '{}'.", target.display());
        }
    }

    Ok(())
}

/// Extracts the first fenced ```` ```agent-protocol ... ``` ```` block from an LLM response.
pub fn extract_fenced_protocol_block(raw: &str) -> Option<String> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut start: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if start.is_none() {
            if t == "```agent-protocol" || t.starts_with("```agent-protocol ") {
                start = Some(i);
            }
        } else if t == "```" {
            let s = start.unwrap();
            let block = lines[s..=i].join("\n");
            return Some(format!("{block}\n"));
        }
    }
    None
}

fn post_json_http_or_https(
    url: &str,
    headers: &[(&str, String)],
    payload: &Value,
) -> Result<Value, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let resp = if url.starts_with("http://") {
        let rest = url.strip_prefix("http://").unwrap();
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let addr = if authority.contains(':') {
            authority.to_string()
        } else {
            format!("{authority}:80")
        };
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| format!("failed connecting to LLM endpoint '{addr}': {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(90)));
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        stream.write_all(&body).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        parse_raw_http_response(&raw)?
    } else if url.starts_with("https://") {
        let mut c = Command::new("curl");
        c.args([
            "-sS",
            "-i",
            "--http1.1",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ]);
        for (k, v) in headers {
            c.arg("-H").arg(format!("{k}: {v}"));
        }
        c.arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().map_err(|e| format!("curl spawn error: {e}"))?;
        if let Some(mut sin) = ch.stdin.take() {
            let _ = sin.write_all(&body);
        }
        let out = ch.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "HTTPS LLM request failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        parse_raw_http_response(&out.stdout)?
    } else {
        return Err(format!("invalid LLM URL '{url}' (expected http:// or https://)"));
    };

    if resp.status_code >= 400 {
        let snippet = String::from_utf8_lossy(&resp.body);
        return Err(format!(
            "LLM endpoint '{url}' returned HTTP {}: {}",
            resp.status_code,
            snippet.chars().take(400).collect::<String>()
        ));
    }
    serde_json::from_slice::<Value>(&resp.body)
        .map_err(|e| format!("invalid JSON from LLM endpoint '{url}': {e}"))
}

fn call_llm_chat(
    provider: &str,
    model: &str,
    system_prompt: &str,
    messages: &[(String, String)],
) -> Result<String, String> {
    match provider {
        "ollama" | "openai" => {
            let (url, api_key) = if provider == "ollama" {
                let base = std::env::var("OLLAMA_BASE_URL")
                    .unwrap_or_else(|_| "http://127.0.0.1:11434".to_string());
                let trimmed = base.trim_end_matches('/');
                let ep = if trimmed.ends_with("/v1/chat/completions") {
                    trimmed.to_string()
                } else if trimmed.ends_with("/v1") {
                    format!("{trimmed}/chat/completions")
                } else {
                    format!("{trimmed}/v1/chat/completions")
                };
                (ep, std::env::var("OLLAMA_API_KEY").ok())
            } else {
                let base = std::env::var("OPENAI_BASE_URL")
                    .unwrap_or_else(|_| "https://api.openai.com/v1".to_string());
                let trimmed = base.trim_end_matches('/');
                let ep = if trimmed.ends_with("/chat/completions") {
                    trimmed.to_string()
                } else {
                    format!("{trimmed}/chat/completions")
                };
                let key = std::env::var("OPENAI_API_KEY").ok();
                if key.is_none() && ep.starts_with("https://api.openai.com") {
                    return Err("OPENAI_API_KEY environment variable is not set".to_string());
                }
                (ep, key)
            };
            let mut msg_arr = vec![json!({"role": "system", "content": system_prompt})];
            for (role, content) in messages {
                msg_arr.push(json!({"role": role, "content": content}));
            }
            let payload = json!({
                "model": model,
                "temperature": 0.0,
                "messages": msg_arr,
            });
            let mut hdrs: Vec<(&str, String)> = Vec::new();
            if let Some(k) = api_key {
                hdrs.push(("Authorization", format!("Bearer {k}")));
            }
            let resp = post_json_http_or_https(&url, &hdrs, &payload)?;
            resp["choices"][0]["message"]["content"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("LLM response missing choices[0].message.content: {resp}"))
        }
        "gemini" => {
            let key = std::env::var("GEMINI_API_KEY")
                .or_else(|_| std::env::var("GOOGLE_API_KEY"))
                .map_err(|_| "GEMINI_API_KEY (or GOOGLE_API_KEY) is not set".to_string())?;
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
            );
            let contents: Vec<Value> = messages
                .iter()
                .map(|(role, content)| {
                    let grole = if role == "assistant" { "model" } else { "user" };
                    json!({"role": grole, "parts": [{"text": content}]})
                })
                .collect();
            let payload = json!({
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": contents,
                "generationConfig": {"temperature": 0.0}
            });
            let resp = post_json_http_or_https(&url, &[], &payload)?;
            resp["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("Gemini response missing candidates[0].content.parts[0].text: {resp}"))
        }
        "anthropic" => {
            let key = std::env::var("ANTHROPIC_API_KEY")
                .map_err(|_| "ANTHROPIC_API_KEY is not set".to_string())?;
            let url = "https://api.anthropic.com/v1/messages";
            let msg_arr: Vec<Value> = messages
                .iter()
                .map(|(role, content)| json!({"role": role, "content": content}))
                .collect();
            let payload = json!({
                "model": model,
                "max_tokens": 2048,
                "temperature": 0.0,
                "system": system_prompt,
                "messages": msg_arr,
            });
            let hdrs = vec![
                ("x-api-key", key),
                ("anthropic-version", "2023-06-01".to_string()),
            ];
            let resp = post_json_http_or_https(url, &hdrs, &payload)?;
            resp["content"][0]["text"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("Anthropic response missing content[0].text: {resp}"))
        }
        other => Err(format!(
            "unsupported --provider '{other}' (supported: ollama, openai, gemini, anthropic)"
        )),
    }
}

/// Closed-loop LLM -> Lean 4 self-verifying rule compiler (`agents-lean draft --llm`).
/// Automatically injects the workspace's real discovered agent tools, calls the LLM,
/// verifies the output through Rust parser + Lean 4 `protocolAudit` + discovered-tool check,
/// and feeds exact errors back to the LLM for up to 3 automatic repair rounds!
pub fn run_llm_protocol_draft_and_verify(
    input_text: &str,
    workspace: &Path,
    kernel_bin: &Path,
    provider_override: Option<&str>,
    model_override: Option<&str>,
    out_path: Option<&Path>,
    append: bool,
) -> Result<(), String> {
    if input_text.trim().is_empty() {
        return Err("empty natural-language input for 'draft --llm'".to_string());
    }

    let provider = if let Some(p) = provider_override {
        p.to_ascii_lowercase()
    } else if std::env::var("OPENAI_API_KEY").is_ok() || std::env::var("OPENAI_BASE_URL").is_ok() {
        "openai".to_string()
    } else if std::env::var("GEMINI_API_KEY").is_ok() || std::env::var("GOOGLE_API_KEY").is_ok() {
        "gemini".to_string()
    } else if std::env::var("ANTHROPIC_API_KEY").is_ok() {
        "anthropic".to_string()
    } else {
        "ollama".to_string()
    };

    let model = if let Some(m) = model_override {
        m.to_string()
    } else {
        match provider.as_str() {
            "openai" => std::env::var("OPENAI_MODEL").unwrap_or_else(|_| "gpt-4o-mini".to_string()),
            "gemini" => std::env::var("GEMINI_MODEL").unwrap_or_else(|_| "gemini-2.5-flash".to_string()),
            "anthropic" => std::env::var("ANTHROPIC_MODEL")
                .unwrap_or_else(|_| "claude-3-5-sonnet-latest".to_string()),
            _ => std::env::var("OLLAMA_MODEL").unwrap_or_else(|_| "qwen2.5-coder:7b".to_string()),
        }
    };

    let catalog = tool_discovery::load_catalog(workspace);
    let tools_section = tool_discovery::format_catalog_for_prompt(&catalog);

    let system_prompt = format!(
        "You are a formal specification compiler for `agents.lean`.\n\
         Convert the user's natural-language rules into ONE fenced ```` ```agent-protocol ... ``` ```` block.\n\
         Output ONLY that fenced block (no extra prose outside the fence).\n\
         \n\
         Valid top-level keys:\n\
         - `context_anchor: true | false`\n\
         - `wait_approval_secs: <int>`\n\
         - `presets: [coding/read-before-edit, coding/test-before-push, coding/test-before-stop, coding/strict-pack, browser/own-page, browser/strict-active-tab, browser/close-own-pages, work/draft-before-send, work/verifier-gate, work/spend-limit, net/secret-taint]`\n\
         - `alias: <raw_tool> -> <canonical_tool>`\n\
         \n\
         Valid rule shapes (list items starting with `- id: <kebab-case-id>`):\n\
         1. Prerequisite: `before: <tools>`, `require: <tools>`, optional `when:`, `where: earlier.arg.<k> == this.arg.<k>`, `invalidated_by:`, `consume_once: true`, `valid_for_secs: <int>`, `message:`\n\
         2. Causal prohibition: `after: <tools>`, `forbid: <tools>`, optional `when:`, `forbid_when:`, `where:`, `cleared_by:`, `clear_field:`, `message:`\n\
         3. Obligation (Stop-Gate): `obligate: <tools>`, `fulfill: <tools>`, optional `when:`, `before_gate: $lifecycle:stop`, `where:`, `message:`\n\
         4. Ordered workflow: `workflow: A -> B -> C`, optional `where:`, `message:`\n\
         5. Quota / Budget / Loop: `limit: <tools>`, `max: <int>`, `mode: total | distinct_by <k> | consecutive_same <k> | sum_of <k>`, optional `when:`, `reset_by:`, `message:`\n\
         6. Direct deny: `deny: <tools>` (supports globs like `slack_*` or `*_delete`), optional `when:`, `message:`\n\
         \n\
         Predicates in `when:` support `and`, `or`, `not`, `==`, `!=`, `>=`, `<=`, `>`, `<`, `starts_with`, `ends_with`, `contains`, `in [...]`, `exists`.\n\
         {tools_section}"
    );

    println!("=== agents.lean Closed-Loop LLM -> Lean 4 Compiler ===");
    println!("Workspace : {}", workspace.display());
    println!("Provider  : {provider} (model={model})");
    if !catalog.tools.is_empty() {
        println!(
            "Tools     : injected {} discovered real agent tool(s) into prompt",
            catalog.tools.len()
        );
    }
    println!();

    let mut messages: Vec<(String, String)> = vec![(
        "user".to_string(),
        format!("Formalize these rules into ```agent-protocol:\n\n{input_text}"),
    )];
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;

    const MAX_ROUNDS: usize = 3;
    for round in 1..=MAX_ROUNDS {
        println!("[Round {round}/{MAX_ROUNDS}] Generating ```agent-protocol``` via {provider}/{model}...");
        let reply = call_llm_chat(&provider, &model, &system_prompt, &messages)?;
        messages.push(("assistant".to_string(), reply.clone()));

        let Some(block) = extract_fenced_protocol_block(&reply) else {
            let err = "Your response did not contain a fenced ```agent-protocol ... ``` block. Output ONLY a single valid ```agent-protocol ... ``` block.";
            println!("  [RETRY] {err}");
            messages.push(("user".to_string(), err.to_string()));
            continue;
        };

        let markdown = format!(
            "# Project Agent Protocol (`AGENTS.md`)\n\n\
> Compiled by `agents-lean draft --llm` ({provider}/{model}) and verified by the Lean 4 kernel.\n\n\
{block}"
        );

        let spec = match protocol::compile_protocol_md(&markdown, workspace, Path::new("AGENTS.md")) {
            Ok(Some(s)) => s,
            Ok(None) => {
                let err = "Parsed empty ```agent-protocol``` block.";
                println!("  [RETRY] {err}");
                messages.push(("user".to_string(), format!("Fix this parser error and return ONLY the repaired ```agent-protocol``` block:\n{err}")));
                continue;
            }
            Err(e) => {
                println!("  [RETRY] Parser rejected round {round}: {e}");
                messages.push(("user".to_string(), format!("Stage 1 fail-closed parser rejected your rules with:\n{e}\n\nFix the syntax error and output ONLY the corrected ```agent-protocol``` block.")));
                continue;
            }
        };

        let audit = kernel.protocol_audit(&spec.presets, &spec.raw_rules)?;
        let ok = audit["ok"].as_bool().unwrap_or(false);
        let err_findings: Vec<String> = audit["findings"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|f| f["severity"].as_str() == Some("error"))
                    .map(|f| {
                        format!(
                            "[{}] {}: {}",
                            f["code"].as_str().unwrap_or("?"),
                            f["ruleId"].as_str().unwrap_or(""),
                            f["message"].as_str().unwrap_or("")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        if !ok || !err_findings.is_empty() {
            let reason = format!(
                "{} {}",
                audit["error"].as_str().unwrap_or(""),
                err_findings.join("; ")
            )
            .trim()
            .to_string();
            println!("  [RETRY] Lean 4 protocolAudit rejected round {round}: {reason}");
            messages.push(("user".to_string(), format!("Lean 4 static audit rejected your rules:\n{reason}\n\nFix every finding and output ONLY the corrected ```agent-protocol``` block.")));
            continue;
        }

        // If real agent tools are cached and round < MAX_ROUNDS, auto-repair mismatched tool names!
        if !catalog.tools.is_empty() && round < MAX_ROUNDS {
            let tmp_md = workspace.join(format!(".agents-lean-draft-check-{}.tmp", std::process::id()));
            let _ = std::fs::write(&tmp_md, &markdown);
            let tool_warns = tool_discovery::check_rules_against_catalog(
                workspace,
                kernel_bin,
                Some(&tmp_md),
                &catalog,
            );
            let _ = std::fs::remove_file(&tmp_md);
            if !tool_warns.is_empty() {
                let diag = tool_warns.join("\n");
                println!("  [RETRY] Real agent tool-name mismatch detected:\n  {diag}");
                messages.push(("user".to_string(), format!("Your rules referenced tool name(s) that do NOT exist in this workspace's discovered agent tools:\n{diag}\n\nReplace them with the exact discovered tool names and output ONLY the corrected ```agent-protocol``` block.")));
                continue;
            }
        }

        println!("\n--- Generated & Lean-4 Verified ```agent-protocol``` (round {round}/{MAX_ROUNDS}) ---\n{block}");
        return verify_and_optionally_write_protocol(
            &markdown,
            &block,
            workspace,
            kernel_bin,
            out_path,
            append,
        );
    }

    Err(format!(
        "draft --llm FAILED after {MAX_ROUNDS} rounds (refusing to write unverified AGENTS.md; fail-closed)."
    ))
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

    #[test]
    fn test_protocol_nl_draft_browser_work_and_obligate() {
        let prompt = "浏览器必须新开页面操作，结束前必须关闭页面；改代码先读后写，改 src/auth 前先看 docs/auth.md，\
                      结束前必须跑测试，禁止改 migrations，发邮件先建草稿，总消费上限 5000，需要人工审批";
        assert!(should_auto_protocol(prompt));
        let draft = draft_protocol_from_nl(prompt, Path::new("/tmp"));
        assert!(draft.guard_block.contains("```agent-protocol"));
        assert!(draft.guard_block.contains("browser/own-page"));
        assert!(draft.guard_block.contains("browser/close-own-pages"));
        assert!(draft.guard_block.contains("coding/read-before-edit"));
        assert!(draft.guard_block.contains("coding/test-before-stop"));
        assert!(draft.guard_block.contains("work/draft-before-send"));
        assert!(draft.guard_block.contains("work/verifier-gate"));
        assert!(draft.guard_block.contains("mode: sum_of amount"));
        assert!(draft.guard_block.contains("max: 5000"));
        assert!(draft.guard_block.contains("id: read-spec-before-src-auth"));
        assert!(draft.guard_block.contains("id: protect-migrations"));

        // Must compile cleanly through fail-closed agent-protocol parser!
        let spec = protocol::compile_protocol_md(&draft.markdown, Path::new("/tmp"), Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert!(spec.presets.contains(&"browser/own-page".to_string()));
        assert!(spec.presets.contains(&"browser/close-own-pages".to_string()));
        assert_eq!(spec.wait_approval_secs, 60);
        assert_eq!(spec.raw_rules.len(), 3);
    }

    #[test]
    fn test_generic_arbitrary_domain_protocol_nl_draft() {
        let prompt = "调用 deploy_k8s 前必须先调用 helm_diff，调用 read_secret 后禁止调用 post_webhook，\
                      禁止调用 slack_*，最多调用 run_migration 2 次，结束前必须调用 cleanup_env";
        let draft = draft_protocol_from_nl(prompt, Path::new("/tmp"));
        assert!(draft.guard_block.contains("before: deploy_k8s"));
        assert!(draft.guard_block.contains("require: helm_diff"));
        assert!(draft.guard_block.contains("after: read_secret"));
        assert!(draft.guard_block.contains("forbid: post_webhook"));
        assert!(draft.guard_block.contains("deny: slack_*"));
        assert!(draft.guard_block.contains("limit: run_migration"));
        assert!(draft.guard_block.contains("max: 2"));
        assert!(draft.guard_block.contains("fulfill: cleanup_env"));

        let spec = protocol::compile_protocol_md(&draft.markdown, Path::new("/tmp"), Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert_eq!(spec.raw_rules.len(), 5);

        let extracted = extract_fenced_protocol_block("Here you go:\n```agent-protocol\ncontext_anchor: true\n```\nDone!");
        assert_eq!(extracted.as_deref(), Some("```agent-protocol\ncontext_anchor: true\n```\n"));
    }
}
