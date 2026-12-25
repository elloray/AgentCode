use crate::http_mcp::parse_raw_http_response;
use crate::kernel_client::KernelClient;
use crate::protocol;
use crate::tool_discovery;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// Traceability entry mapping a user's natural-language clause to the generated rule and Lean 4 theorem.
#[derive(Debug, Clone)]
pub struct DraftExplanation {
    pub intent: String,
    pub rule: String,
    pub theorem: String,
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
        let is_hard_sep = matches!(
            c,
            '\n' | '。' | '；' | ';' | '，' | ',' | '！' | '!' | '?' | '？'
        );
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
        let is_tok_char = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/' | ':');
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

/// Deterministically compile CN/EN natural-language rules directly into a verified
/// ```` ```agent-protocol ```` contract (Universal Formal Protocol for Coding, Browser & WorkAgents).
pub fn draft_protocol_from_nl(text: &str, workspace: &Path) -> DraftResult {
    let clauses = split_clauses(text);
    let mut presets: Vec<String> = Vec::new();
    let mut custom_blocks: Vec<String> = Vec::new();
    let mut explanations: Vec<DraftExplanation> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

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
                theorem: "checkFast_eq_allowed".to_string(),
            });
        }

        // 2. Browser: must close own pages before stopping (`browser/close-own-pages`)
        if contains_any(
            &low,
            &[
                "结束前关闭",
                "结束前必须关闭",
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
                theorem: "sinceBoundFlag_implies_ok_witness".to_string(),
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
            let want_fresh = contains_any(
                &low,
                &["新鲜", "有效期", "fresh", "ttl", "分钟", "秒", "min", "sec"],
            );
            let pid = if want_fresh {
                "coding/fresh-test-before-push"
            } else {
                "coding/test-before-push"
            };
            push_unique(&mut presets, pid.to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: format!("presets: {pid}"),
                theorem: "checkFast_eq_allowed".to_string(),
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
                rule: "presets: net/secret-taint (after Read(.env/keys) forbid outbound egress)"
                    .to_string(),
                theorem: "forbidAfter_blocks_after_trigger".to_string(),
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
                theorem: "checkFast_eq_allowed".to_string(),
            });
        }

        // A quality verdict is not a human approval or an identity attestation.
        if contains_any(&low, &["verifier-gate", "verifier gate", "verify_quality"]) {
            push_unique(&mut presets, "work/verifier-gate".to_string());
            explanations.push(DraftExplanation {
                intent: clause.clone(),
                rule: "presets: work/verifier-gate (doc, version, verdict)".to_string(),
                theorem: "checkFast_eq_allowed".to_string(),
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
                        theorem: "checkFast_eq_allowed".to_string(),
                    });
                }
            } else {
                push_unique(&mut presets, "work/spend-limit".to_string());
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "presets: work/spend-limit (sum_of amount <= 10000)".to_string(),
                    theorem: "checkFast_eq_allowed".to_string(),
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
                        theorem: "checkFast_eq_allowed".to_string(),
                    });
                }
            } else {
                push_unique(&mut presets, "coding/anti-loop".to_string());
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "presets: coding/anti-loop".to_string(),
                    theorem: "checkFast_eq_allowed".to_string(),
                });
            }
        }
        // 11. Blast-radius: distinct files cap
        else if contains_any(
            &low,
            &["个文件", "文件", "files", "blast radius", "blast-radius"],
        ) && contains_any(
            &low,
            &["最多", "不超过", "上限", "max", "at most", "limit", "cap"],
        ) {
            if let Some(n) = extract_first_positive_int(clause) {
                let id = "blast-radius-files".to_string();
                if seen_ids.insert(id.clone()) {
                    custom_blocks.push(format!(
                        "- id: {id}\n  limit: Edit, MultiEdit, Write\n  max: {n}\n  mode: distinct_by path\n  message: \"At most {n} distinct files may be modified per session.\""
                    ));
                    explanations.push(DraftExplanation {
                        intent: clause.clone(),
                        rule: format!("limit[{id}]: distinct_by path <= {n}"),
                        theorem: "checkFast_eq_allowed".to_string(),
                    });
                }
            } else {
                push_unique(&mut presets, "coding/blast-radius".to_string());
                explanations.push(DraftExplanation {
                    intent: clause.clone(),
                    rule: "presets: coding/blast-radius".to_string(),
                    theorem: "checkFast_eq_allowed".to_string(),
                });
            }
        }

        // 12. "Before editing <A> read <B>" / "改 <A> 前先看 <B>"
        if contains_any(
            &low,
            &[
                "前先看",
                "前先读",
                "前必须读",
                "before editing",
                "before modifying",
            ],
        ) {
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
                        rule: format!(
                            "requireSince[{id}]: Read('{doc_p}') before Edit('{target_p}')"
                        ),
                        theorem: "checkFast_eq_allowed".to_string(),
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
                            theorem: "deny_rule_blocks".to_string(),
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
                        theorem: "checkFast_eq_allowed".to_string(),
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
                        theorem: "forbidAfter_blocks_after_trigger".to_string(),
                    });
                }
            }
        }

        // 14c. Generic Stop-Gate obligation: `调用 A 后结束前必须调用 B` / `obligate A fulfill B` / `结束前必须调用 B`
        if !tool_toks.is_empty()
            && !contains_any(
                &low,
                &[
                    "关闭页面",
                    "关掉页面",
                    "跑测试",
                    "test-before-stop",
                    "close-own-pages",
                ],
            )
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
            let (trig, ful) =
                if tool_toks.len() >= 2 && contains_any(&low, &["后", "after", "obligate"]) {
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
                    rule: format!(
                        "obligate[{id}]: after {trig} fulfill {ful} before $lifecycle:stop"
                    ),
                    theorem: "obligate_blocks_unfulfilled".to_string(),
                });
            }
        }

        // 14d. Generic tool call quota: `最多调用 A N 次` / `limit A to N` / `at most N A`
        if !tool_toks.is_empty()
            && !contains_any(
                &low,
                &[
                    "文件",
                    "files",
                    "消费",
                    "花费",
                    "预算",
                    "spend",
                    "budget",
                    "连续",
                    "consecutive",
                ],
            )
            && contains_any(
                &low,
                &[
                    "最多调用",
                    "最多执行",
                    "最多运行",
                    "不超过",
                    "limit ",
                    "at most ",
                    "max ",
                ],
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
                        theorem: "checkFast_eq_allowed".to_string(),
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
                        theorem: "deny_rule_blocks".to_string(),
                    });
                }
            }
        }
    }

    if presets.is_empty() && custom_blocks.is_empty() {
        notes.push("No supported clause found. Supply explicit rules, trusted facts and acceptance examples.".into());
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
> Proposed by `agents-lean draft`. Review source clauses and modeled facts before deployment.\n\n\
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
        "a",
        "an",
        "the",
        "to",
        "of",
        "in",
        "on",
        "at",
        "by",
        "for",
        "from",
        "with",
        "and",
        "or",
        "not",
        "no",
        "is",
        "are",
        "be",
        "do",
        "does",
        "don't",
        "dont",
        "must",
        "should",
        "can",
        "cannot",
        "never",
        "always",
        "only",
        "before",
        "after",
        "then",
        "first",
        "require",
        "requires",
        "requiring",
        "need",
        "needs",
        "forbid",
        "forbids",
        "deny",
        "denies",
        "block",
        "blocks",
        "disallow",
        "obligate",
        "fulfill",
        "limit",
        "max",
        "most",
        "times",
        "time",
        "once",
        "stop",
        "stopping",
        "finish",
        "finishing",
        "end",
        "session",
        "tool",
        "tools",
        "call",
        "calling",
        "run",
        "running",
        "use",
        "using",
        "execute",
        "executing",
        "invoke",
        "all",
        "any",
        "per",
        "rule",
        "rules",
        "agent",
        "agents",
        "please",
    ];
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        let cleaned = cur.trim_matches(|c: char| matches!(c, ':' | '`' | '.' | '-'));
        if !cleaned.is_empty() {
            let low = cleaned.to_ascii_lowercase();
            let is_num = cleaned.chars().all(|c| c.is_ascii_digit());
            let has_alpha = cleaned.chars().any(|c| c.is_ascii_alphabetic()) || cleaned == "*";
            if !is_num && has_alpha && !STOP.contains(&low.as_str()) && !cleaned.contains('/') {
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
        for sep in [
            " require ",
            " must call ",
            " must run ",
            " must ",
            " call ",
            " run ",
        ] {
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
        if contains_any(
            &after_low,
            &[
                "禁止", "严禁", "不能", "不可", "不得", "不要", "forbid", "deny", "block",
            ],
        ) {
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
        for sep in [
            " forbid ",
            " deny ",
            " block ",
            " never call ",
            " never run ",
        ] {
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
/// Only exact forms can be activated by the offline drafter. Keyword
/// suggestions remain useful as a preview, but are never a coverage proof.
fn with_coverage(text: &str, draft: &DraftResult) -> Result<String, String> {
    let mut body = draft
        .guard_block
        .trim_end()
        .strip_suffix("```")
        .ok_or("missing fence")?
        .to_owned();
    let mut unresolved = Vec::new();
    let mut n = 0;
    for (idx, clause) in split_clauses(text).into_iter().enumerate() {
        let compact: String = clause.chars().filter(|c| !c.is_whitespace()).collect();
        let hints: Vec<_> = draft
            .explanations
            .iter()
            .filter(|e| e.intent == clause)
            .collect();
        let token = extract_tool_tokens(&clause);
        let before = split_generic_before_require(&clause);
        let after = split_generic_after_forbid(&clause);
        let start = n;
        let mut add = |rule: &str, facts: &str, yes: Value, no: Value| {
            n += 1;
            body.push_str(&format!("\n- clause: source-{}-{n}\n  intent: {clause}\n  rule: {rule}\n  facts: [{facts}]\n  positive: {yes}\n  negative: {no}\n",idx+1));
        };
        let call = |tool: &str, args: Value| json!({"tool":tool,"args":args});
        let event = |name: &str, args: Value, out: Value| json!({"call":call(name,args),"ok":true,"out":out});
        let case = |history: Value, c: Value| json!({"history":history,"call":c});
        let sample = json!({"path":"example.txt"});
        let page = json!({"pageId":7});
        let open = event("new_page", json!({}), page.clone());
        let stop = call("$lifecycle:stop", json!({}));
        let generic_id = hints.iter().find_map(|e| {
            e.rule
                .split_once('[')
                .and_then(|(_, v)| v.split_once(']').map(|(id, _)| id))
        });
        if matches!(
            compact.as_str(),
            "浏览器必须新开页面操作"
                | "浏览器必须新开页面"
                | "浏览器必须新开页面并在结束前关闭"
                | "结束前必须关闭页面"
                | "browser/own-page"
                | "browser/close-own-pages"
        ) {
            if compact.contains("新开") || compact == "browser/own-page" {
                let click = call("click", page.clone());
                add(
                    "browser:own-page",
                    "pageId",
                    case(json!([open]), click.clone()),
                    case(json!([]), click),
                );
            }
            if compact.contains("关闭") || compact == "browser/close-own-pages" {
                add(
                    "browser:close-own-pages",
                    "pageId",
                    case(
                        json!([open, event("close_page", page, json!({}))]),
                        stop.clone(),
                    ),
                    case(json!([open]), stop),
                );
            }
        } else if matches!(
            compact.as_str(),
            "改代码先读后写" | "修改已有文件前先读" | "coding/read-before-edit"
        ) {
            let edit = call("Edit", sample.clone());
            add(
                "coding:read-before-edit",
                "path",
                case(json!([event("Read", sample, json!({}))]), edit.clone()),
                case(json!([]), edit),
            );
        } else if matches!(
            compact.as_str(),
            "结束前必须跑测试" | "coding/test-before-stop"
        ) {
            let edit = event("Edit", sample, json!({}));
            add(
                "coding:test-before-stop",
                "$host:test_pass",
                case(
                    json!([edit, event("$host:test_pass", json!({}), json!({}))]),
                    stop.clone(),
                ),
                case(json!([edit]), stop),
            );
        } else if matches!(
            compact.as_str(),
            "发邮件先建草稿" | "work/draft-before-send"
        ) {
            let draft_id = json!({"draftId":"d1"});
            let send = call("send_email", draft_id.clone());
            add(
                "work:draft-before-send",
                "draftId",
                case(
                    json!([event("create_draft", json!({}), draft_id)]),
                    send.clone(),
                ),
                case(json!([]), send),
            );
        } else if let Some(id) = generic_id {
            if let Some((target, need)) = before {
                if compact == format!("调用{target}前必须先调用{need}")
                    || clause == format!("before {target} require {need}")
                    || clause == format!("require {need} before {target}")
                {
                    let c = call(&target, json!({}));
                    add(
                        id,
                        &need,
                        case(json!([event(&need, json!({}), json!({}))]), c.clone()),
                        case(json!([]), c),
                    );
                }
            } else if let Some((trigger, forbid)) = after {
                if compact == format!("调用{trigger}后禁止调用{forbid}")
                    || clause == format!("after {trigger} forbid {forbid}")
                {
                    let c = call(&forbid, json!({}));
                    add(
                        id,
                        &trigger,
                        case(json!([]), c.clone()),
                        case(json!([event(&trigger, json!({}), json!({}))]), c),
                    );
                }
            } else if let [tool] = token.as_slice() {
                if compact == format!("禁止调用{tool}")
                    || clause == format!("deny {tool}")
                    || clause == format!("never call {tool}")
                {
                    add(
                        id,
                        "tool",
                        case(json!([]), call("Read", sample)),
                        case(json!([]), call(&tool.replace('*', "sample"), json!({}))),
                    );
                } else if let Some(cap) = extract_first_positive_int(&clause) {
                    if cap <= 100 && compact == format!("最多调用{tool}{cap}次") {
                        let c = call(tool, json!({}));
                        add(
                            id,
                            "tool,count",
                            case(json!([]), c.clone()),
                            case(
                                json!(vec![event(tool, json!({}), json!({})); cap as usize]),
                                c,
                            ),
                        );
                    }
                }
            }
        }
        if n == start || hints.is_empty() {
            unresolved.push(format!("UNMAPPED #{}: {clause}", idx + 1));
        } else {
            println!(
                "  MAPPED #{}: {clause} ({} executable pair(s))",
                idx + 1,
                n - start
            );
        }
    }
    if !unresolved.is_empty() || n == 0 {
        return Err(format!(
            "{}\nCoverage incomplete. No policy written. Specify facts, object/version bindings and positive/negative clause examples. See examples/review-policy.md.",
            unresolved.join("\n")
        ));
    }
    Ok(format!("{body}```\n"))
}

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

    println!(
        "=== agents.lean Natural-Language Protocol Auto-Formalizer (```agent-protocol```) ==="
    );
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

    println!(
        "\n--- 2. Generated ```agent-protocol``` Contract ---\n{}",
        draft.guard_block
    );

    let covered = with_coverage(input_text, &draft)?;
    let markdown = draft.markdown.replace(&draft.guard_block, &covered);
    verify_and_optionally_write_protocol(
        &markdown, &covered, workspace, kernel_bin, out_path, append,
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
    println!(
        "  VERDICT: PASS (Lean static audit and declared examples only. Review the interpretation.)"
    );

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
            return Err("target already exists, no policy written".into());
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
            let merged = protocol::compile_protocol_md(&existing, workspace, &target)?
                .ok_or("missing merged contract")?;
            kernel.protocol_init_fast(&merged.presets, &merged.raw_rules)?;
            std::fs::write(&target, existing)
                .map_err(|e| format!("failed appending '{}': {e}", target.display()))?;
            println!(
                "\nAppended Lean-verified agent-protocol block to '{}'.",
                target.display()
            );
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
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        stream.write_all(&body).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        parse_raw_http_response(&raw)?
    } else if url.starts_with("https://") {
        let mut c = crate::daemon::tool_command("curl");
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
        return Err(format!(
            "invalid LLM URL '{url}' (expected http:// or https://)"
        ));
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
                .ok_or_else(|| {
                    format!("Gemini response missing candidates[0].content.parts[0].text: {resp}")
                })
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
            "gemini" => {
                std::env::var("GEMINI_MODEL").unwrap_or_else(|_| "gemini-2.5-flash".to_string())
            }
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
         Every source clause must have its own - clause: <id> item with intent: <exact original clause>, rule: <expanded rule ID>, facts: [field names], positive: <single-line JSON>, negative: <single-line JSON>. Example JSON is an object containing history (array of events with call, ok, out) and call (object with tool, args). The positive must be allowed, the negative rejected by that exact rule. Do not invent missing facts.\n\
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
        println!(
            "[Round {round}/{MAX_ROUNDS}] Generating ```agent-protocol``` via {provider}/{model}..."
        );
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

        let spec = match protocol::compile_protocol_md(&markdown, workspace, Path::new("AGENTS.md"))
        {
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

        let missing: Vec<_> = split_clauses(input_text)
            .into_iter()
            .filter(|clause| {
                !spec
                    .raw_rules
                    .iter()
                    .any(|r| r["kind"] == "clause" && r["intent"] == *clause)
            })
            .collect();
        if !missing.is_empty() || spec.observe_mode || spec.allow_raw_shell {
            let issue = format!(
                "UNMAPPED clauses: {missing:?}. Require explicit examples and enforcement."
            );
            println!("  [RETRY] {issue}");
            messages.push(("user".into(), issue));
            continue;
        }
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
            let tmp_md = workspace.join(format!(
                ".agents-lean-draft-check-{}.tmp",
                std::process::id()
            ));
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

        println!(
            "\n--- Generated & Lean-4 Verified ```agent-protocol``` (round {round}/{MAX_ROUNDS}) ---\n{block}"
        );
        return verify_and_optionally_write_protocol(
            &markdown, &block, workspace, kernel_bin, out_path, append,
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
    fn test_protocol_nl_draft_browser_work_and_obligate() {
        let prompt = "浏览器必须新开页面操作，结束前必须关闭页面；改代码先读后写，改 src/auth 前先看 docs/auth.md，\
                      结束前必须跑测试，禁止改 migrations，发邮件先建草稿，总消费上限 5000，需要人工审批";
        let draft = draft_protocol_from_nl(prompt, Path::new("/tmp"));
        assert!(draft.guard_block.contains("```agent-protocol"));
        assert!(draft.guard_block.contains("browser/own-page"));
        assert!(draft.guard_block.contains("browser/close-own-pages"));
        assert!(draft.guard_block.contains("coding/read-before-edit"));
        assert!(draft.guard_block.contains("coding/test-before-stop"));
        assert!(draft.guard_block.contains("work/draft-before-send"));
        assert!(!draft.guard_block.contains("work/verifier-gate"));
        assert!(with_coverage(prompt, &draft).is_err());
        assert!(draft.guard_block.contains("mode: sum_of amount"));
        assert!(draft.guard_block.contains("max: 5000"));
        assert!(draft.guard_block.contains("id: read-spec-before-src-auth"));
        assert!(draft.guard_block.contains("id: protect-migrations"));

        // Must compile cleanly through fail-closed agent-protocol parser!
        let spec = protocol::compile_protocol_md(
            &draft.markdown,
            Path::new("/tmp"),
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        assert!(spec.presets.contains(&"browser/own-page".to_string()));
        assert!(
            spec.presets
                .contains(&"browser/close-own-pages".to_string())
        );
        assert_eq!(spec.wait_approval_secs, 0);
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

        let spec = protocol::compile_protocol_md(
            &draft.markdown,
            Path::new("/tmp"),
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(spec.raw_rules.len(), 5);

        let extracted = extract_fenced_protocol_block(
            "Here you go:\n```agent-protocol\ncontext_anchor: true\n```\nDone!",
        );
        assert_eq!(
            extracted.as_deref(),
            Some("```agent-protocol\ncontext_anchor: true\n```\n")
        );
    }
}
