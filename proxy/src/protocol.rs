//! Universal Formal Protocol Engine (`protocol.rs`).
//!
//! Domain-independent, O(1) incremental runtime compliance engine backed by the
//! machine-checked Lean 4 universal rule algebra (`kernel/AgentGuard/Protocol.lean`).
//!
//! Capabilities:
//! - Compiles ```` ```agent-protocol ```` blocks (presets + 6 orthogonal rule kinds:
//!   `requireSince`, `forbidAfter`, `workflow`, `limit`, `deny` + rich boolean matchers
//!   + tool aliases + output extractors).
//! - Enforces Two-Phase Pre-Check / Post-Commit lifecycle:
//!   1. `pre_check`: O(1) evaluation via Lean `protocolEvalFast` (proven 100% identical to
//!      full-history `allowed` by theorem `checkFast_eq_allowed`).
//!   2. `post_commit`: commits ONLY real execution outcomes (`ok = false` never counts as
//!      evidence, theorem `witness_ok`) and updates `FastState` + deterministic working-memory
//!      context anchor to survive LLM context compaction.
//! - Supports trusted `record_host_signal` (`$host:<name>`), `spawn_subsession` inheritance,
//!   offline Lean 4 replay (`verify_log`), Per-Rule Compliance Certificates (`generate_report`),
//!   static auditing (`audit_spec`), and a warm NDJSON stdio server (`run_protocol_serve`).

use crate::adapters::{
    AdapterConfig, ExtractStrategy, Extractor, build_canonical_call,
    extract_tool_outputs_with_args, normalize_arg_key, normalize_path_value, normalize_tool_name,
    response_succeeded,
};
use crate::audit::{
    GENESIS_HASH, constant_time_eq_str, hmac_sha256_hex, load_signing_key, sha256_hex,
};
use crate::daemon::{DEFAULT_SESSION_ID, FlockGuard, runtime_base_dir, workspace_id};
use crate::kernel_client::KernelClient;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "browser.rs"]
mod browser;
#[path = "l1.rs"]
mod l1;
#[cfg(test)]
pub(crate) use browser::chrome_inventory;
pub(crate) use l1::{certify as certify_l1, ensure_observable};
#[path = "contracts.rs"]
mod contracts;
use contracts::{ToolContract, parse_contract, parse_meta};
const SNAPSHOT_VERSION: u32 = 9;
const MAX_PENDING_CALLS: usize = 256;
const WORLD_SYNC_MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ProtocolSpec {
    pub presets: Vec<String>,
    pub raw_rules: Vec<Value>,
    pub contracts: BTreeMap<String, ToolContract>,
    pub adapter: AdapterConfig,
    /// When true, `post_commit` emits a compact deterministic working-memory anchor string
    /// that hooks can inject into the model's context to defeat context-compaction amnesia.
    pub context_anchor: bool,
    /// When > 0, if a call is blocked solely/partially on `$host:approve`, `pre_check` pauses
    /// up to this many seconds (releasing flock) waiting for a live human approval signal.
    pub wait_approval_secs: u64,
    /// When false (default), Pure Protocol Mode enforces Safe-Exec fail-closed shell guarding
    /// on Bash/exec_command/shell calls so agents cannot bypass file/git/network rules via raw shell.
    /// Set `allow_raw_shell: true` only when shell commands are intentionally unguarded.
    pub allow_raw_shell: bool,
    /// When true (`mode: observe`), log would-be blocks without denying execution.
    pub observe_mode: bool,
    /// Audited read-only / build / test command prefixes allowed in Pure Protocol Mode Safe-Exec.
    pub safe_commands: Vec<String>,
    /// Exact audited test invocations whose exit-0 completion automatically records `$host:test_pass`.
    pub test_commands: Vec<String>,
    pub hash: String,
    /// Exact source bytes, separate from the normalized semantic policy hash.
    pub document_sha256: String,
    pub source: PathBuf,
}

/// Set by the adapter, never inferred from caller-provided identifiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Channel {
    #[default]
    Direct,
    Exec,
    Patch,
    Hook,
    Mcp,
    Sdk,
}

#[derive(Debug, Clone, Default)]
pub struct CallContext<'a> {
    pub channel: Channel,
    pub tool_use_id: Option<&'a str>,
    pub cwd: Option<&'a Path>,
    pub agent_id: Option<&'a str>,
    pub wait_approval_secs: Option<u64>,
    /// Optional explicit Unix timestamp in seconds (defaults to trusted host wall clock `now_secs()`).
    pub now_ts: Option<u64>,
    /// True when the caller is running in observe mode (CLI `--observe` or `mode: observe`).
    pub observe_mode: bool,
}

#[derive(Debug, Clone)]
pub struct PreDecision {
    pub issued: bool,
    /// Head immediately after the check was persisted, obtained under the session lock.
    pub chain_head: String,
    pub allow: bool,
    /// True for unbypassable runtime invariants (e.g. `agents-lean:self-protect`) that stay
    /// hard-blocked even under `mode: observe`.
    pub hard_deny: bool,
    pub violations: Vec<(String, String)>,
    pub state_summary: Vec<String>,
    pub seq: u64,
    pub world_sync_invalidated: Option<String>,
    pub hot_approved: bool,
}

#[derive(Debug, Clone)]
pub struct CommitOutcome {
    pub seq: u64,
    pub ok: bool,
    pub state_summary: Vec<String>,
    pub context_anchor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingCheck {
    channel: Channel,
    seq: u64,
    tool_use_id: Option<String>,
    request_hash: String,
    missing: Option<String>,
    call: Value,
    #[serde(default)]
    created_ms: u64,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    observed: bool,
    #[serde(default)]
    dispatched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolSnapshot {
    version: u32,
    runtime: crate::engine::Engine,
    policy_hash: String,
    document_sha256: String,
    #[serde(default)]
    l1_pin: Option<l1::Pin>,
    expanded_rules: Vec<Value>,
    seq: u64,
    last_hash: String,
    fast_state: Value,
    #[serde(default)]
    state_summary: Vec<String>,
    #[serde(default)]
    pending: Vec<PendingCheck>,
    /// World-Sync ground-truth SHA-256 fingerprints of workspace-relative files seen on Read/Edit.
    #[serde(default)]
    file_hashes: BTreeMap<String, String>,
    browser: browser::Ledger,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

/// Computes an on-disk SHA-256 fingerprint for a workspace-relative file path.
/// Returns `Some("DELETED")` if the file no longer exists, `Some(hex)` for regular files <= 16 MB,
/// or `None` for non-workspace/unreadable/oversized paths.
fn workspace_file_fingerprint(workspace: &Path, rel_path: &str) -> Option<String> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.contains("..") {
        return None;
    }
    let full = workspace.join(rel_path);
    if !full.exists() {
        return Some("DELETED".to_string());
    }
    let meta = std::fs::metadata(&full).ok()?;
    if !meta.is_file() || meta.len() > WORLD_SYNC_MAX_BYTES {
        return None;
    }
    let bytes = std::fs::read(&full).ok()?;
    Some(sha256_hex(&bytes))
}

fn declaration_for<'a>(rules: &'a [Value], name: &str) -> Option<&'a Value> {
    rules
        .iter()
        .find(|r| r["kind"] == "tool" && r["name"] == name)
}

fn policy_manifest(
    presets: &[String],
    rules: &[Value],
    adapter: &AdapterConfig,
    contracts: &BTreeMap<String, ToolContract>,
    wait_approval_secs: u64,
    context_anchor: bool,
    allow_raw_shell: bool,
    observe_mode: bool,
    safe_commands: &[String],
    test_commands: &[String],
) -> Value {
    json!({
        "engine": "agent-protocol/meta-1",
        "contracts": contracts,
        "waitApprovalSecs": wait_approval_secs,
        "presets": presets,
        "rules": rules,
        "aliases": adapter.aliases,
        "extractors": adapter.extractors,
        "contextAnchor": context_anchor,
        "allowRawShell": allow_raw_shell,
        "observeMode": observe_mode,
        "safeCommands": safe_commands,
        "testCommands": test_commands,
    })
}

// ---------------------------------------------------------------------------------------------
// ```agent-protocol DSL Parser (Fail-Closed, Supporting All 6 Universal Rule Kinds)
// ---------------------------------------------------------------------------------------------

/// An unsupported policy fence must not disappear as an ordinary code sample
/// beside a valid policy. The compiler deliberately accepts only one spelling.
fn markdown_fence(line: &str) -> Option<(char, usize, &str, bool)> {
    let line = line.trim().trim_start_matches('\u{feff}');
    let body = line.trim_start_matches(['>', ' ', '\t', '-', '+', '*']);
    let mark = body.chars().next()?;
    if !matches!(mark, '`' | '~') {
        return None;
    }
    let count = body.chars().take_while(|c| *c == mark).count();
    (count >= 3).then(|| (mark, count, body[count..].trim(), body != line))
}

fn policy_language(info: &str) -> Option<String> {
    let lang = info
        .split_whitespace()
        .next()?
        .trim_matches(['{', '.', '}'])
        .to_ascii_lowercase()
        .replace('_', "-");
    (lang.starts_with("agent-") || lang == "agentprotocol").then_some(lang)
}

pub(crate) fn extract_protocol_blocks(md: &str) -> Result<Vec<(usize, String)>, String> {
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut other: Option<(char, usize)> = None;
    let mut start = 0usize;
    let mut cur = String::new();
    for (idx, line) in md.lines().enumerate() {
        let ln = idx + 1;
        if in_block {
            if line.trim() == "```" {
                if cur.lines().all(|l| without_comment(l).trim().is_empty()) {
                    return Err(format!("line {start}: empty agent-protocol block"));
                }
                blocks.push((start, std::mem::take(&mut cur)));
                in_block = false;
            } else {
                cur.push_str(line);
                cur.push('\n');
            }
            continue;
        }
        let Some((mark, count, info, nested)) = markdown_fence(line) else {
            continue;
        };
        if policy_language(info).is_some() {
            if nested || other.is_some() || mark != '`' || count != 3 || info != "agent-protocol" {
                return Err(format!(
                    "line {ln}: unsupported policy format '{info}'. Only a standalone ```agent-protocol block is accepted."
                ));
            }
            in_block = true;
            start = ln + 1;
        } else if let Some((opening, width)) = other {
            if mark == opening && count >= width && info.is_empty() {
                other = None;
            }
        } else {
            other = Some((mark, count));
        }
    }
    if in_block {
        return Err(format!(
            "line {start}: unclosed ```agent-protocol block (fail-closed)"
        ));
    }
    Ok(blocks)
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn list_parts(raw: &str, ln: usize) -> Result<Vec<&str>, String> {
    let t = raw.trim();
    let invalid = || format!("line {ln}: invalid or ambiguous list '{t}'");
    let inner = if let Some(rest) = t.strip_prefix('[') {
        rest.strip_suffix(']').ok_or_else(invalid)?
    } else {
        t
    };
    let parts = split_top_level(inner, ",");
    if parts.iter().any(|part| {
        let v = part.trim();
        v.is_empty() || (!v.starts_with(['"', '\'']) && v.contains(['[', ']']))
    }) {
        return Err(invalid());
    }
    Ok(parts)
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        && !s.contains([',', '[', ']', '"', '\'', '<', '>', '='])
}

fn parse_tool_list(
    raw: &str,
    aliases: &BTreeMap<String, String>,
    ln: usize,
) -> Result<Vec<String>, String> {
    let parts = list_parts(raw, ln)?;
    let mut tools = Vec::new();
    for part in &parts {
        let name = unquote(part);
        let canonical = normalize_tool_name(&name, aliases);
        let all = name == "*" || name.eq_ignore_ascii_case("any");
        if all && parts.len() == 1 && part.trim() == name {
            return Ok(vec![]);
        }
        if all
            || !valid_name(&name)
            || !valid_name(&canonical)
            || canonical == "*"
            || canonical.eq_ignore_ascii_case("any")
            || tools.contains(&canonical)
        {
            return Err(format!("line {ln}: invalid or ambiguous tool list '{raw}'"));
        }
        tools.push(canonical);
    }
    Ok(tools)
}

fn parse_text_literal(raw: &str, ln: usize) -> Result<String, String> {
    let t = raw.trim();
    let invalid = || format!("line {ln}: invalid literal '{t}'");
    if t.starts_with('"') {
        return serde_json::from_str::<String>(t).map_err(|_| invalid());
    }
    if let Some(inner) = t.strip_prefix('\'') {
        let mut chars = inner.chars().peekable();
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\'' if chars.peek().is_none() => return Ok(value),
                '\'' => return Err(invalid()),
                '\\' if matches!(chars.peek(), Some('\'' | '\\')) => {
                    value.push(chars.next().unwrap());
                }
                _ => value.push(c),
            }
        }
        return Err(invalid());
    }
    if t.is_empty()
        || t.contains(char::is_whitespace)
        || t.contains([
            '"', '\'', '[', ']', '(', ')', '{', '}', ',', '=', '!', '<', '>', '&', '|',
        ])
        || matches!(
            t,
            "and"
                | "or"
                | "not"
                | "in"
                | "contains"
                | "matches"
                | "starts_with"
                | "ends_with"
                | "exists"
        )
    {
        return Err(invalid());
    }
    Ok(t.to_owned())
}

fn parse_scalar_literal(
    raw: &str,
    is_path_key: bool,
    workspace: &Path,
    ln: usize,
) -> Result<Value, String> {
    let t = raw.trim();
    if t == "true" {
        return Ok(json!(true));
    }
    if t == "false" {
        return Ok(json!(false));
    }
    if let Ok(n) = t.parse::<i64>() {
        return Ok(json!(n));
    }
    if let Ok(n) = t.parse::<u64>() {
        return Ok(json!(n));
    }
    if t.parse::<f64>().is_ok() {
        return Err(format!("line {ln}: unsupported number '{t}'"));
    }
    let s = parse_text_literal(t, ln)?;
    if is_path_key {
        let norm = normalize_path_value(&s, workspace, workspace)
            .map_err(|e| format!("line {ln}: invalid path '{t}': {e}"))?;
        return Ok(json!(norm));
    }
    Ok(json!(s))
}

fn parse_field_ref(raw: &str, ln: usize) -> Result<(String, String), String> {
    let t = raw.trim();
    if t.split('.').any(|part| {
        part.is_empty()
            || part.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(
                        c,
                        '[' | ']' | '(' | ')' | ',' | '"' | '\'' | '=' | '<' | '>' | '!'
                    )
            })
    }) {
        return Err(format!("line {ln}: invalid field '{t}'"));
    }
    if let Some(k) = t
        .strip_prefix("this.arg.")
        .or_else(|| t.strip_prefix("earlier.arg."))
        .or_else(|| t.strip_prefix("arg."))
    {
        if k.is_empty() {
            return Err(format!("line {ln}: empty arg key in '{t}'"));
        }
        return Ok(("arg".to_string(), normalize_arg_key(k)));
    }
    if let Some(k) = t
        .strip_prefix("earlier.out.")
        .or_else(|| t.strip_prefix("out."))
    {
        if k.is_empty() {
            return Err(format!("line {ln}: empty out key in '{t}'"));
        }
        return Ok(("out".to_string(), k.to_string()));
    }
    Err(format!(
        "line {ln}: expected field reference 'arg.<k>' / 'out.<k>' / 'this.arg.<k>' / 'earlier.arg.<k>' / 'earlier.out.<k>', got '{t}'"
    ))
}

fn split_top_level<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut quote = None;
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += if b == b'\\' { 2 } else { 1 };
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && bytes[i..].starts_with(sep.as_bytes()) {
            parts.push(&s[start..i]);
            i += sep.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// Parses boolean predicate expressions: `or`, `and`, `not`, and atomic operators
/// (`==`, `!=`, `>=`, `<=`, `>`, `<`, `starts_with`, `ends_with`, `contains`, `in [...]`, `exists`).
fn parse_pred_expr(raw: &str, workspace: &Path, ln: usize) -> Result<Value, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(format!("line {ln}: missing predicate"));
    }
    if t == "true" || t == "*" {
        return Ok(json!({"kind": "tt"}));
    }

    // 1. Lowest precedence: ` or `
    let or_parts = split_top_level(t, " or ");
    if or_parts.len() > 1 {
        let mut acc = parse_pred_expr(or_parts[0], workspace, ln)?;
        for part in &or_parts[1..] {
            let rhs = parse_pred_expr(part, workspace, ln)?;
            acc = json!({"kind": "or", "a": acc, "b": rhs});
        }
        return Ok(acc);
    }

    // 2. Next precedence: ` and `
    let and_parts = split_top_level(t, " and ");
    if and_parts.len() > 1 {
        let mut acc = parse_pred_expr(and_parts[0], workspace, ln)?;
        for part in &and_parts[1..] {
            let rhs = parse_pred_expr(part, workspace, ln)?;
            acc = json!({"kind": "and", "a": acc, "b": rhs});
        }
        return Ok(acc);
    }

    // 3. Unary `not ` or parenthesized expression
    if let Some(inner) = t.strip_prefix("not ") {
        let sub = parse_pred_expr(inner, workspace, ln)?;
        return Ok(json!({"kind": "not", "a": sub}));
    }
    if t.starts_with('(') && t.ends_with(')') {
        return parse_pred_expr(&t[1..t.len() - 1], workspace, ln);
    }

    if let Some(keys) = t
        .strip_prefix("distinct(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let fields = keys
            .split(',')
            .map(|s| parse_field_ref(s.trim(), ln))
            .collect::<Result<Vec<_>, _>>()?;
        if fields.len() < 2 || fields.iter().collect::<HashSet<_>>().len() != fields.len() {
            return Err(format!(
                "line {ln}: distinct requires two or more different identity fields"
            ));
        }
        let field = encode_field_or_composite(&fields);
        return Ok(json!({"kind":"atom","atom":{"op":"distinct","field":field}}));
    }
    // 4. Unary `exists`
    if let Some(lhs) = t.strip_suffix(" exists") {
        let (from, key) = parse_field_ref(lhs, ln)?;
        return Ok(
            json!({"kind": "atom", "atom": {"op": "exists", "field": {"from": from, "key": key}}}),
        );
    }

    // 5. Binary keyword/symbolic operators
    let ops: [(&str, &str); 11] = [
        (" starts_with ", "startsWith"),
        (" ends_with ", "endsWith"),
        (" contains ", "contains"),
        (" matches ", "matches"),
        (" in ", "inList"),
        (" == ", "eq"),
        (" != ", "ne"),
        (" >= ", "ge"),
        (" <= ", "le"),
        (" > ", "gt"),
        (" < ", "lt"),
    ];
    for (sep, op) in ops {
        if let [lhs, rhs] = split_top_level(t, sep).as_slice() {
            let (from, key) = parse_field_ref(lhs, ln)?;
            let field = json!({"from": from, "key": key});
            let is_path = from == "arg" && key == "path";
            let atom = match op {
                "startsWith" | "endsWith" | "contains" | "matches" => {
                    json!({"op": op, "field": field, "val": parse_text_literal(rhs, ln)?})
                }
                "inList" => {
                    let inner = rhs
                        .trim()
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .ok_or_else(|| format!("line {ln}: expected a bracketed list"))?;
                    let mut vals = Vec::new();
                    for item in split_top_level(inner, ",") {
                        vals.push(parse_scalar_literal(item, is_path, workspace, ln)?);
                    }
                    json!({"op": "inList", "field": field, "vals": vals})
                }
                "gt" | "ge" | "lt" | "le" => {
                    let n: i64 = rhs.trim().parse().map_err(|_| {
                        format!("line {ln}: operator '{op}' requires an integer, got '{rhs}'")
                    })?;
                    json!({"op": op, "field": field, "val": n})
                }
                _ => {
                    let v = parse_scalar_literal(rhs, is_path, workspace, ln)?;
                    json!({"op": op, "field": field, "val": v})
                }
            };
            return Ok(json!({"kind": "atom", "atom": atom}));
        }
    }

    Err(format!(
        "line {ln}: could not parse predicate expression '{t}'"
    ))
}

type RawItem = Vec<(usize, String, String)>;

struct ParsedBlockBundle {
    presets: Vec<String>,
    context_anchor: bool,
    wait_approval_secs: u64,
    allow_raw_shell: bool,
    observe_mode: bool,
    safe_commands: Vec<String>,
    test_commands: Vec<String>,
    aliases: BTreeMap<String, String>,
    items: Vec<RawItem>,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum TopListMode {
    None,
    Presets,
    SafeCommands,
    TestCommands,
}

// Markdown examples allow a comment at a word boundary, never inside a literal.
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    let mut boundary = true;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || (ch == '\'' && (boundary || line[..i].ends_with(['[', ',', '(']))) {
            quote = Some(ch);
        } else if ch == '#' && boundary {
            return line[..i].trim_end();
        }
        boundary = ch.is_whitespace();
    }
    line
}

fn singleton(seen: &mut BTreeMap<String, usize>, key: &str, ln: usize) -> Result<(), String> {
    if let Some(prev) = seen.insert(key.to_owned(), ln) {
        return Err(format!(
            "line {ln}: duplicate field '{key}' (first at line {prev})"
        ));
    }
    Ok(())
}

fn validate_item(item: &RawItem) -> Result<(), String> {
    let mut seen = BTreeMap::new();
    for (ln, key, value) in item {
        let k = match key.as_str() {
            "transition" | "forbid_in" => continue,
            "gate" => "before_gate",
            "fulfill_field" | "clear_field" => "invalidate_field",
            "json_path" | "line_marker" | "after_prefix" | "key_value" => "extraction_strategy",
            other => other,
        };
        singleton(&mut seen, k, *ln)?;
        if unquote(value).trim().is_empty()
            || (value == "[]" && !matches!(k, "inputs" | "outputs" | "witness"))
        {
            return Err(format!("line {ln}: empty '{key}'"));
        }
        if matches!(k, "consume_once" | "as_string") && !matches!(value.as_str(), "true" | "false")
        {
            return Err(format!("line {ln}: '{key}' must be true or false"));
        }
    }
    for (key, prerequisite) in [
        ("invalidate_when", "invalidated_by"),
        ("invalidate_field", "where"),
    ] {
        if seen.contains_key(key) && !seen.contains_key(prerequisite) {
            return Err(format!("line {}: {key} requires {prerequisite}", seen[key]));
        }
    }
    Ok(())
}

fn parse_top_and_items(blocks: &[(usize, String)]) -> Result<ParsedBlockBundle, String> {
    let mut presets = Vec::new();
    let mut context_anchor = false;
    let mut wait_approval_secs = 0u64;
    let mut allow_raw_shell = false;
    let mut observe_mode = false;
    let mut safe_commands: Vec<String> = Vec::new();
    let mut test_commands: Vec<String> = Vec::new();
    let mut aliases = BTreeMap::new();
    let mut items: Vec<RawItem> = Vec::new();
    let mut seen = BTreeMap::new();

    let mut add_preset = |raw: &str, ln: usize| -> Result<(), String> {
        let preset = unquote(raw);
        if !valid_name(&preset) || presets.contains(&preset) {
            return Err(format!("line {ln}: invalid or duplicate preset '{preset}'"));
        }
        presets.push(preset);
        Ok(())
    };
    let push_validated_cmd = |raw: &str, ln: usize, dst: &mut Vec<String>| -> Result<(), String> {
        let cleaned = unquote(raw);
        if cleaned.is_empty() {
            return Err(format!("line {ln}: empty command entry"));
        }
        let valid = crate::safe_exec::validate_safe_command_prefix(&cleaned)
            .map_err(|e| format!("line {ln}: {e}"))?;
        if dst.contains(&valid) {
            return Err(format!("line {ln}: duplicate command entry"));
        }
        dst.push(valid);
        Ok(())
    };

    for (start, body) in blocks {
        let mut top_list = TopListMode::None;
        let mut in_item = false;
        for (i, line) in body.lines().enumerate() {
            let line = without_comment(line);
            let ln = start + i;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();

            // Top-level directives (`presets:`, `mode:`, `safe_commands:`, `test_commands:`, `context_anchor:`, `wait_approval_secs:`, `allow_raw_shell:`, `alias:`)
            if indent == 0 && !trimmed.starts_with("- ") {
                top_list = TopListMode::None;
                in_item = false;
                let key = trimmed.split(':').next().unwrap();
                if key != "alias" {
                    singleton(&mut seen, key, ln)?;
                }
                if let Some(rest) = trimmed.strip_prefix("presets:") {
                    let rest = rest.trim();
                    if rest.is_empty() {
                        top_list = TopListMode::Presets;
                    } else {
                        for p in list_parts(rest, ln)? {
                            add_preset(p, ln)?;
                        }
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("mode:") {
                    match unquote(rest).as_str() {
                        "enforce" => observe_mode = false,
                        "observe" => observe_mode = true,
                        other => {
                            return Err(format!(
                                "line {ln}: invalid mode '{other}' (expected 'enforce' or 'observe')"
                            ));
                        }
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("safe_commands:") {
                    let rest = rest.trim();
                    if rest.is_empty() {
                        top_list = TopListMode::SafeCommands;
                    } else {
                        for item in list_parts(rest, ln)? {
                            push_validated_cmd(item, ln, &mut safe_commands)?;
                        }
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("test_commands:") {
                    let rest = rest.trim();
                    if rest.is_empty() {
                        top_list = TopListMode::TestCommands;
                    } else {
                        for item in list_parts(rest, ln)? {
                            push_validated_cmd(item, ln, &mut test_commands)?;
                        }
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("context_anchor:") {
                    match rest.trim() {
                        "true" => context_anchor = true,
                        "false" => context_anchor = false,
                        other => {
                            return Err(format!("line {ln}: invalid context_anchor '{other}'"));
                        }
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("wait_approval_secs:") {
                    wait_approval_secs = rest.trim().parse::<u64>().map_err(|_| {
                        format!(
                            "line {ln}: invalid integer '{}' for wait_approval_secs",
                            rest.trim()
                        )
                    })?;
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("allow_raw_shell:") {
                    match rest.trim() {
                        "true" => allow_raw_shell = true,
                        "false" => allow_raw_shell = false,
                        other => {
                            return Err(format!("line {ln}: invalid allow_raw_shell '{other}'"));
                        }
                    }
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("alias:") {
                    let (lhs, rhs) = rest.split_once("->").ok_or_else(|| {
                        format!("line {ln}: expected 'alias: <raw_tool> -> <canonical_tool>'")
                    })?;
                    let (lhs, rhs) = (unquote(lhs), unquote(rhs));
                    if [&lhs, &rhs].iter().any(|name| {
                        !valid_name(name) || name.contains('*') || name.eq_ignore_ascii_case("any")
                    }) || is_forged_host_tool(&lhs, &rhs)
                        || lhs == rhs
                    {
                        return Err(format!("line {ln}: invalid or reserved alias"));
                    }
                    singleton(&mut seen, &format!("alias:{lhs}"), ln)?;
                    aliases.insert(lhs, rhs);
                    continue;
                }
                if matches!(
                    trimmed,
                    "rules:" | "extractors:" | "meta_rules:" | "contracts:"
                ) {
                    continue;
                }
                return Err(format!(
                    "line {ln}: unknown directive '{key}' or missing indentation"
                ));
            }

            if top_list != TopListMode::None {
                if let Some(rest) = trimmed.strip_prefix("- ") {
                    let looks_like_rule_kv = rest.starts_with("id:")
                        || rest.starts_with("meta:")
                        || rest.starts_with("tool:")
                        || rest.starts_with("clause:")
                        || rest.starts_with("extract:")
                        || rest.starts_with("before:")
                        || rest.starts_with("after:")
                        || rest.starts_with("deny:")
                        || rest.starts_with("limit:")
                        || rest.starts_with("workflow:")
                        || rest.starts_with("obligate:");
                    if !looks_like_rule_kv {
                        match top_list {
                            TopListMode::Presets => {
                                add_preset(rest, ln)?;
                            }
                            TopListMode::SafeCommands => {
                                push_validated_cmd(rest, ln, &mut safe_commands)?;
                            }
                            TopListMode::TestCommands => {
                                push_validated_cmd(rest, ln, &mut test_commands)?;
                            }
                            TopListMode::None => {}
                        }
                        continue;
                    }
                }
                top_list = TopListMode::None;
            }

            let (is_new, kv) = match trimmed.strip_prefix("- ") {
                Some(rest) => (true, rest.trim()),
                None => (false, trimmed),
            };
            let Some((k, v)) = kv.split_once(':') else {
                return Err(format!("line {ln}: expected 'key: value', got '{trimmed}'"));
            };
            let entry = (ln, k.trim().to_string(), v.trim().to_string());
            if is_new {
                in_item = true;
                items.push(vec![entry]);
            } else if in_item {
                items.last_mut().unwrap().push(entry);
            } else {
                return Err(format!(
                    "line {ln}: rule/extractor entries must start with '- '"
                ));
            }
        }
    }

    for (lhs, rhs) in &aliases {
        if normalize_tool_name(rhs, &aliases) != *rhs {
            let ln = seen[&format!("alias:{lhs}")];
            return Err(format!(
                "line {ln}: '{rhs}' must be a canonical alias destination"
            ));
        }
    }
    for (name, empty) in [
        ("presets", presets.is_empty()),
        ("safe_commands", safe_commands.is_empty()),
    ] {
        if let Some(ln) = seen.get(name).filter(|_| empty) {
            return Err(format!("line {ln}: empty '{name}'"));
        }
    }
    if seen.contains_key("test_commands") && test_commands.is_empty() {
        return Err(
            "test_commands requires an explicit command. An empty list cannot select defaults."
                .into(),
        );
    }
    for cmd in &test_commands {
        let argv = crate::safe_exec::split_safe_argv(cmd)?;
        if crate::safe_exec::match_verified_test_argv(&argv, std::slice::from_ref(cmd), &[])
            .is_none()
        {
            return Err(format!(
                "Invalid or non-executing test_commands entry '{cmd}'"
            ));
        }
    }
    Ok(ParsedBlockBundle {
        presets,
        context_anchor,
        wait_approval_secs,
        allow_raw_shell,
        observe_mode,
        safe_commands,
        test_commands,
        aliases,
        items,
    })
}

fn item_get<'a>(item: &'a RawItem, key: &str) -> Option<&'a (usize, String, String)> {
    item.iter().find(|(_, k, _)| k == key)
}

fn item_get_all<'a>(item: &'a RawItem, key: &str) -> Vec<&'a (usize, String, String)> {
    item.iter().filter(|(_, k, _)| k == key).collect()
}

fn parse_extract_item(
    item: &RawItem,
    aliases: &BTreeMap<String, String>,
) -> Result<Extractor, String> {
    let ln0 = item[0].0;
    for (ln, k, _) in item {
        if !matches!(
            k.as_str(),
            "extract"
                | "out"
                | "json_path"
                | "line_marker"
                | "after_prefix"
                | "key_value"
                | "as_string"
        ) {
            return Err(format!(
                "line {ln}: unknown key '{k}' in extractor (expected extract, out, json_path|line_marker|after_prefix|key_value, as_string)"
            ));
        }
    }
    let tool = item_get(item, "extract")
        .map(|(_, _, v)| normalize_tool_name(&unquote(v), aliases))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("line {ln0}: extractor missing non-empty 'extract'"))?;
    let out = item_get(item, "out")
        .map(|(_, _, v)| unquote(v))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("line {ln0}: extractor missing non-empty 'out'"))?;
    let as_string = item_get(item, "as_string")
        .map(|(_, _, v)| v.trim() == "true")
        .unwrap_or(false);

    let strategy = if let Some((_, _, v)) = item_get(item, "json_path") {
        ExtractStrategy::JsonPath(unquote(v))
    } else if let Some((_, _, v)) = item_get(item, "line_marker") {
        ExtractStrategy::LineMarker(unquote(v))
    } else if let Some((_, _, v)) = item_get(item, "after_prefix") {
        ExtractStrategy::AfterPrefix(unquote(v))
    } else if let Some((_, _, v)) = item_get(item, "key_value") {
        ExtractStrategy::KeyValue(unquote(v))
    } else {
        return Err(format!(
            "line {ln0}: extractor for '{tool}' must specify one of: json_path, line_marker, after_prefix, key_value"
        ));
    };

    Ok(Extractor {
        tool,
        out,
        strategy,
        as_string,
    })
}

fn encode_field_or_composite(fields: &[(String, String)]) -> Value {
    if fields.len() == 1 {
        json!({"from": fields[0].0, "key": fields[0].1})
    } else {
        let arr: Vec<Value> = fields
            .iter()
            .map(|(f, k)| json!({"from": f, "key": k}))
            .collect();
        json!({"from": "composite", "fields": arr})
    }
}

fn parse_field_list_value(raw: &str, ln: usize) -> Result<Value, String> {
    let mut parsed = Vec::new();
    for part in raw.split(',') {
        let t = part.trim();
        parsed.push(parse_field_ref(t, ln)?);
    }
    if parsed.is_empty() {
        return Err(format!("line {ln}: empty field list '{raw}'"));
    }
    Ok(encode_field_or_composite(&parsed))
}

/// Parses single-field or composite multi-field `where:` clauses such as:
///   `earlier.arg.path == this.arg.path`
///   `earlier.arg.tenantId == this.arg.tenantId and earlier.arg.docId == this.arg.docId`
/// Returns `Ok(Some(binding_json))` for variable bindings, or `Ok(None)` if single literal predicate.
fn parse_composite_binding_clauses(
    where_raw: &str,
    ln: usize,
    allow_fulfill_rhs: bool,
    explicit_inv_field: Option<(usize, &str)>,
) -> Result<Option<Value>, String> {
    let parts = split_top_level(where_raw, " and ");
    if parts.iter().any(|s| s.trim().is_empty()) {
        return Err(format!("line {ln}: empty 'where:' clause"));
    }
    let mut earlier_fields: Vec<(String, String)> = Vec::new();
    let mut target_args: Vec<String> = Vec::new();
    let mut fulfill_fields: Vec<(String, String)> = Vec::new();

    for part in &parts {
        let (lhs, rhs) = part.split_once("==").ok_or_else(|| {
            format!("line {ln}: expected 'earlier.<arg|out>.<key> == this.arg.<key>' in '{part}'")
        })?;
        let (efrom, ekey) = parse_field_ref(lhs, ln)?;
        let rhs_trim = rhs.trim();
        if allow_fulfill_rhs {
            let (ffrom, fkey) = if let Some(rest) = rhs_trim.strip_prefix("fulfill.") {
                parse_field_ref(rest, ln)?
            } else if let Some(rest) = rhs_trim.strip_prefix("this.") {
                parse_field_ref(rest, ln)?
            } else {
                parse_field_ref(rhs_trim, ln)?
            };
            earlier_fields.push((efrom, ekey));
            target_args.push(fkey.clone());
            fulfill_fields.push((ffrom, fkey));
        } else if rhs_trim.starts_with("this.arg.") {
            let (_, key) = parse_field_ref(rhs_trim, ln)?;
            earlier_fields.push((efrom, ekey));
            target_args.push(key);
        } else if parts.len() == 1 {
            // Single literal comparison (`earlier.arg.path == "docs/spec.md"`) handled by caller
            return Ok(None);
        } else {
            return Err(format!(
                "line {ln}: composite 'where:' clauses must bind 'earlier.<arg|out>.<k> == this.arg.<k>' (got '{part}')"
            ));
        }
    }

    let inv_field = match explicit_inv_field {
        Some((iln, raw_iv)) => parse_field_list_value(raw_iv, iln)?,
        None if allow_fulfill_rhs => encode_field_or_composite(&fulfill_fields),
        None => Value::Null,
    };

    let mut obj = json!({
        "earlierField": encode_field_or_composite(&earlier_fields),
        "targetArg": target_args[0],
        "invalidateField": inv_field,
    });
    if target_args.len() > 1 {
        obj["targetFields"] = json!(target_args);
    }
    Ok(Some(obj))
}

fn parse_rule_item(
    item: &RawItem,
    workspace: &Path,
    aliases: &BTreeMap<String, String>,
) -> Result<Value, String> {
    let ln0 = item[0].0;
    let id = item_get(item, "id")
        .map(|(_, _, v)| unquote(v))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("line {ln0}: protocol rule missing non-empty 'id'"))?;
    let message = item_get(item, "message")
        .map(|(_, _, v)| json!(unquote(v)))
        .unwrap_or(Value::Null);

    // Kind 5: `deny:`
    if let Some((_, _, deny_tools)) = item_get(item, "deny") {
        for (ln, k, _) in item {
            if !matches!(k.as_str(), "id" | "deny" | "when" | "message") {
                return Err(format!("line {ln}: unknown key '{k}' in deny rule '{id}'"));
            }
        }
        let pred = match item_get(item, "when") {
            Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
            None => json!({"kind": "tt"}),
        };
        return Ok(json!({
            "id": id,
            "kind": "deny",
            "message": message,
            "target": {"tools": parse_tool_list(deny_tools, aliases, ln0)?, "pred": pred, "requireOk": true}
        }));
    }

    // Kind 6: `obligate` (`obligate:` + `fulfill:` + optional `before_gate:` + optional `where:`)
    if let Some((_, _, trig_tools)) = item_get(item, "obligate") {
        for (ln, k, _) in item {
            if !matches!(
                k.as_str(),
                "id" | "obligate"
                    | "when"
                    | "fulfill"
                    | "fulfill_when"
                    | "before_gate"
                    | "gate"
                    | "where"
                    | "fulfill_field"
                    | "clear_field"
                    | "message"
            ) {
                return Err(format!(
                    "line {ln}: unknown key '{k}' in obligate rule '{id}'"
                ));
            }
        }
        let (_, _, ful_tools) = item_get(item, "fulfill").ok_or_else(|| {
            format!("line {ln0}: obligate rule '{id}' missing required 'fulfill:'")
        })?;
        let trig_pred = match item_get(item, "when") {
            Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
            None => json!({"kind": "tt"}),
        };
        let ful_pred = match item_get(item, "fulfill_when") {
            Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
            None => json!({"kind": "tt"}),
        };
        let gate_tools = item_get(item, "before_gate")
            .or_else(|| item_get(item, "gate"))
            .map(|(ln, _, g)| parse_tool_list(g, aliases, *ln))
            .transpose()?
            .unwrap_or_else(|| vec!["$lifecycle:stop".to_string()]);
        let bind_val = if let Some((ln, _, where_raw)) = item_get(item, "where") {
            let explicit_inv = item_get(item, "fulfill_field")
                .or_else(|| item_get(item, "clear_field"))
                .map(|(cln, _, cv)| (*cln, cv.as_str()));
            parse_composite_binding_clauses(where_raw, *ln, true, explicit_inv)?
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        return Ok(json!({
            "id": id,
            "kind": "obligate",
            "message": message,
            "trigger": {"tools": parse_tool_list(trig_tools, aliases, ln0)?, "pred": trig_pred, "requireOk": true},
            "fulfill": {"tools": parse_tool_list(ful_tools, aliases, ln0)?, "pred": ful_pred, "requireOk": true},
            "gate": {"tools": gate_tools, "pred": {"kind": "tt"}, "requireOk": true},
            "bind": bind_val
        }));
    }

    // Kind 2: `forbidAfter` (`after:` + `forbid:`, with optional per-entity `where:` / `clear_field:`)
    if let Some((_, _, after_tools)) = item_get(item, "after") {
        for (ln, k, _) in item {
            if !matches!(
                k.as_str(),
                "id" | "after"
                    | "after_when"
                    | "forbid"
                    | "forbid_when"
                    | "where"
                    | "cleared_by"
                    | "clear_field"
                    | "invalidate_field"
                    | "message"
            ) {
                return Err(format!(
                    "line {ln}: unknown key '{k}' in forbidAfter rule '{id}'"
                ));
            }
        }
        let (_, _, forbid_tools) = item_get(item, "forbid").ok_or_else(|| {
            format!("line {ln0}: forbidAfter rule '{id}' missing required 'forbid:'")
        })?;
        let trig_pred = match item_get(item, "after_when") {
            Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
            None => json!({"kind": "tt"}),
        };
        let forb_pred = match item_get(item, "forbid_when") {
            Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
            None => json!({"kind": "tt"}),
        };
        let cleared = match item_get(item, "cleared_by") {
            Some((_, _, cl)) => {
                json!({"tools": parse_tool_list(cl, aliases, ln0)?, "pred": {"kind": "tt"}, "requireOk": true})
            }
            None => Value::Null,
        };
        let bind_val = if let Some((ln, _, where_raw)) = item_get(item, "where") {
            let explicit_inv = item_get(item, "clear_field")
                .or_else(|| item_get(item, "invalidate_field"))
                .map(|(cln, _, cv)| (*cln, cv.as_str()));
            parse_composite_binding_clauses(where_raw, *ln, false, explicit_inv)?.ok_or_else(
                || {
                    format!(
                        "line {ln}: forbidAfter 'where:' right-hand side must be 'this.arg.<key>'"
                    )
                },
            )?
        } else {
            Value::Null
        };
        return Ok(json!({
            "id": id,
            "kind": "forbidAfter",
            "message": message,
            "trigger": {"tools": parse_tool_list(after_tools, aliases, ln0)?, "pred": trig_pred, "requireOk": true},
            "forbidden": {"tools": parse_tool_list(forbid_tools, aliases, ln0)?, "pred": forb_pred, "requireOk": true},
            "clearedBy": cleared,
            "bind": bind_val
        }));
    }

    // Kind 3: `workflow:`
    if let Some((_, _, init_state)) = item_get(item, "workflow") {
        for (ln, k, _) in item {
            if !matches!(
                k.as_str(),
                "id" | "workflow" | "transition" | "forbid_in" | "message"
            ) {
                return Err(format!(
                    "line {ln}: unknown key '{k}' in workflow rule '{id}'"
                ));
            }
        }
        let mut transitions = Vec::new();
        for (ln, _, raw_t) in item_get_all(item, "transition") {
            // Syntax: `<from> -> <to> on <tools> [when <pred>]`
            let (states_part, on_part) = raw_t.split_once(" on ").ok_or_else(|| {
                format!("line {ln}: expected 'transition: <from> -> <to> on <tool> [when <pred>]'")
            })?;
            let (from_s, to_s) = states_part
                .split_once("->")
                .ok_or_else(|| format!("line {ln}: expected '<from> -> <to>' in transition"))?;
            let (tools_s, pred_json) = if let Some((ts, ps)) = on_part.split_once(" when ") {
                (ts, parse_pred_expr(ps, workspace, *ln)?)
            } else {
                (on_part, json!({"kind": "tt"}))
            };
            transitions.push(json!({
                "fromState": unquote(from_s),
                "toState": unquote(to_s),
                "onEvent": {"tools": parse_tool_list(tools_s, aliases, *ln)?, "pred": pred_json, "requireOk": true}
            }));
        }
        let mut forbids = Vec::new();
        for (ln, _, raw_f) in item_get_all(item, "forbid_in") {
            // Syntax: `<state> -> <tools> [when <pred>]`
            let (st_s, rest) = raw_f.split_once("->").ok_or_else(|| {
                format!("line {ln}: expected 'forbid_in: <state> -> <tool>[, ...] [when <pred>]'")
            })?;
            let (tools_s, pred_json) = if let Some((ts, ps)) = rest.split_once(" when ") {
                (ts, parse_pred_expr(ps, workspace, *ln)?)
            } else {
                (rest, json!({"kind": "tt"}))
            };
            forbids.push(json!({
                "state": unquote(st_s),
                "pattern": {"tools": parse_tool_list(tools_s, aliases, *ln)?, "pred": pred_json, "requireOk": true}
            }));
        }
        return Ok(json!({
            "id": id,
            "kind": "workflow",
            "message": message,
            "initial": unquote(init_state),
            "transitions": transitions,
            "forbidInState": forbids
        }));
    }

    // Kind 4: `limit:`
    if let Some((_, _, limit_tools)) = item_get(item, "limit") {
        for (ln, k, _) in item {
            if !matches!(
                k.as_str(),
                "id" | "limit" | "when" | "max" | "mode" | "reset_by" | "message"
            ) {
                return Err(format!("line {ln}: unknown key '{k}' in limit rule '{id}'"));
            }
        }
        let (mln, _, max_s) = item_get(item, "max")
            .ok_or_else(|| format!("line {ln0}: limit rule '{id}' missing required 'max:'"))?;
        let max_count: u64 = max_s
            .trim()
            .parse()
            .map_err(|_| format!("line {mln}: invalid integer '{max_s}' for limit max"))?;
        let limit_mode = match item_get(item, "mode") {
            None => json!({"mode": "total"}),
            Some((ln, _, m)) => {
                let mt = m.trim();
                if mt == "total" {
                    json!({"mode": "total"})
                } else if let Some(sk) = mt.strip_prefix("total per ") {
                    json!({"mode": "totalPer", "scopeKey": normalize_arg_key(sk.trim())})
                } else if let Some(k) = mt.strip_prefix("distinct_by ") {
                    json!({"mode": "distinctBy", "argKey": normalize_arg_key(k.trim())})
                } else if let Some(k) = mt.strip_prefix("consecutive_same ") {
                    json!({"mode": "consecutiveSame", "argKey": normalize_arg_key(k.trim())})
                } else if let Some(rest) = mt.strip_prefix("sum_of ") {
                    if let Some((ak, sk)) = rest.split_once(" per ") {
                        json!({
                            "mode": "sumOfPer",
                            "argKey": normalize_arg_key(ak.trim()),
                            "scopeKey": normalize_arg_key(sk.trim())
                        })
                    } else {
                        json!({"mode": "sumOf", "argKey": normalize_arg_key(rest.trim())})
                    }
                } else {
                    return Err(format!(
                        "line {ln}: invalid limit mode '{mt}' (expected 'total', 'total per <scope>', 'distinct_by <key>', 'consecutive_same <key>', 'sum_of <key>', or 'sum_of <key> per <scope>')"
                    ));
                }
            }
        };
        let pred = match item_get(item, "when") {
            Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
            None => json!({"kind": "tt"}),
        };
        let reset_by = match item_get(item, "reset_by") {
            Some((_, _, rb)) => {
                json!({"tools": parse_tool_list(rb, aliases, ln0)?, "pred": {"kind": "tt"}, "requireOk": true})
            }
            None => Value::Null,
        };
        return Ok(json!({
            "id": id,
            "kind": "limit",
            "message": message,
            "target": {"tools": parse_tool_list(limit_tools, aliases, ln0)?, "pred": pred, "requireOk": true},
            "maxCount": max_count,
            "limitMode": limit_mode,
            "resetBy": reset_by
        }));
    }

    // Kind 1 (Default): `requireSince` (`before:` + `require:`)
    for (ln, k, _) in item {
        if !matches!(
            k.as_str(),
            "id" | "before"
                | "require"
                | "require_when"
                | "when"
                | "where"
                | "invalidated_by"
                | "invalidate_when"
                | "invalidate_field"
                | "consume_once"
                | "valid_for_secs"
                | "message"
        ) {
            return Err(format!(
                "line {ln}: unknown key '{k}' in protocol rule '{id}'"
            ));
        }
    }
    let (_, _, before_tools) = item_get(item, "before")
        .ok_or_else(|| format!("line {ln0}: rule '{id}' needs one of 'before:', 'after:', 'workflow:', 'limit:', or 'deny:'"))?;
    let (_, _, require_tools) = item_get(item, "require")
        .ok_or_else(|| format!("line {ln0}: rule '{id}' missing required 'require:'"))?;

    let target_pred = match item_get(item, "when") {
        Some((ln, _, v)) => parse_pred_expr(v, workspace, *ln)?,
        None => json!({"kind": "tt"}),
    };

    let mut need_pred = match item_get(item, "require_when") {
        Some((ln, _, expr)) => parse_pred_expr(expr, workspace, *ln)?,
        None => json!({"kind": "tt"}),
    };
    let mut bind_val = Value::Null;

    if let Some((ln, _, where_raw)) = item_get(item, "where") {
        let explicit_inv =
            item_get(item, "invalidate_field").map(|(iln, _, iv)| (*iln, iv.as_str()));
        if let Some(bv) = parse_composite_binding_clauses(where_raw, *ln, false, explicit_inv)? {
            bind_val = bv;
        } else {
            if item_get(item, "require_when").is_some() || explicit_inv.is_some() {
                return Err(format!(
                    "line {ln}: use require_when for predicates and where for field bindings"
                ));
            }
            let (lhs, rhs) = where_raw.split_once("==").ok_or_else(|| {
                format!("line {ln}: expected 'where: earlier.<arg|out>.<key> == <this.arg.key | \"value\" | number>'")
            })?;
            let (from, key) = parse_field_ref(lhs, *ln)?;
            let is_path = from == "arg" && key == "path";
            let lit = parse_scalar_literal(rhs.trim(), is_path, workspace, *ln)?;
            need_pred = json!({
                "kind": "atom",
                "atom": {"op": "eq", "field": {"from": from, "key": key}, "val": lit}
            });
        }
    }

    let inv_by = match item_get(item, "invalidated_by") {
        Some((_, _, inv_tools)) => {
            let ipred = match item_get(item, "invalidate_when") {
                Some((iln, _, v)) => parse_pred_expr(v, workspace, *iln)?,
                None => json!({"kind": "tt"}),
            };
            json!({"tools": parse_tool_list(inv_tools, aliases, ln0)?, "pred": ipred, "requireOk": true})
        }
        None => Value::Null,
    };

    let consume_once = item_get(item, "consume_once")
        .map(|(_, _, v)| v.trim() == "true")
        .unwrap_or(false);

    let valid_for_secs: Value = match item_get(item, "valid_for_secs") {
        None => Value::Null,
        Some((vln, _, v)) => {
            let secs: u64 = v
                .trim()
                .parse()
                .map_err(|_| format!("line {vln}: invalid integer '{v}' for valid_for_secs"))?;
            json!(secs)
        }
    };

    Ok(json!({
        "id": id,
        "kind": "requireSince",
        "message": message,
        "target": {"tools": parse_tool_list(before_tools, aliases, ln0)?, "pred": target_pred, "requireOk": true},
        "need": {"tools": parse_tool_list(require_tools, aliases, ln0)?, "pred": need_pred, "requireOk": true},
        "bind": bind_val,
        "invalidatedBy": inv_by,
        "consumeOnce": consume_once,
        "validForSecs": valid_for_secs,
    }))
}

/// Compile all ```` ```agent-protocol ```` blocks in `md`. Returns `Ok(None)` if none present.
pub fn compile_protocol_md(
    md: &str,
    workspace: &Path,
    source: &Path,
) -> Result<Option<ProtocolSpec>, String> {
    let blocks = extract_protocol_blocks(md)?;
    if blocks.is_empty() {
        return Ok(None);
    }
    let bundle = parse_top_and_items(&blocks)?;
    let mut adapter = AdapterConfig::with_builtins();
    adapter.aliases = bundle.aliases;
    let mut raw_rules = Vec::new();
    let mut contracts = BTreeMap::new();
    let mut ids = BTreeMap::new();
    let mut metas = Vec::new();
    for item in &bundle.items {
        validate_item(item)?;
        if item_get(item, "tool").is_some() {
            let (tool, contract) = parse_contract(item, workspace, &adapter.aliases)?;
            singleton(&mut ids, &format!("tool:{tool}"), item[0].0)?;
            let mut declaration = serde_json::to_value(&contract).map_err(|e| e.to_string())?;
            declaration["kind"] = json!("tool");
            declaration["name"] = json!(tool);
            raw_rules.push(declaration);
            contracts.insert(tool, contract);
        } else if item_get(item, "clause").is_some() {
            let clause = contracts::parse_clause(item)?;
            singleton(&mut ids, clause["id"].as_str().unwrap(), item[0].0)?;
            raw_rules.push(clause);
        } else if item_get(item, "meta").is_some() {
            metas.push(item);
        } else if item_get(item, "extract").is_some() {
            let ex = parse_extract_item(item, &adapter.aliases)?;
            singleton(
                &mut ids,
                &format!("extract:{}:{}", ex.tool, ex.out),
                item[0].0,
            )?;
            adapter.extractors.push(ex);
        } else {
            let rule = parse_rule_item(item, workspace, &adapter.aliases)?;
            singleton(&mut ids, rule["id"].as_str().unwrap(), item[0].0)?;
            raw_rules.push(rule);
        }
    }
    if bundle.presets.is_empty()
        && raw_rules
            .iter()
            .all(|r| matches!(r["kind"].as_str(), Some("clause" | "tool")))
    {
        return Err("empty agent-protocol policy: declare at least one rule or preset".into());
    }
    for item in metas {
        let meta = parse_meta(item, workspace, &adapter.aliases, &contracts)?;
        singleton(&mut ids, meta["id"].as_str().unwrap(), item[0].0)?;
        raw_rules.push(meta);
    }
    let manifest = policy_manifest(
        &bundle.presets,
        &raw_rules,
        &adapter,
        &contracts,
        bundle.wait_approval_secs,
        bundle.context_anchor,
        bundle.allow_raw_shell,
        bundle.observe_mode,
        &bundle.safe_commands,
        &bundle.test_commands,
    );
    let hash = sha256_hex(manifest.to_string().as_bytes());
    Ok(Some(ProtocolSpec {
        presets: bundle.presets,
        raw_rules,
        contracts,
        adapter,
        context_anchor: bundle.context_anchor,
        wait_approval_secs: bundle.wait_approval_secs,
        allow_raw_shell: bundle.allow_raw_shell,
        observe_mode: bundle.observe_mode,
        safe_commands: bundle.safe_commands,
        test_commands: bundle.test_commands,
        hash,
        document_sha256: sha256_hex(md.as_bytes()),
        source: source.to_path_buf(),
    }))
}

impl ProtocolSpec {
    fn manifest(&self) -> Value {
        policy_manifest(
            &self.presets,
            &self.raw_rules,
            &self.adapter,
            &self.contracts,
            self.wait_approval_secs,
            self.context_anchor,
            self.allow_raw_shell,
            self.observe_mode,
            &self.safe_commands,
            &self.test_commands,
        )
    }

    /// Combined Safe-Exec allowlist (`safe_commands` + `test_commands`) so declaring a custom
    /// test command automatically permits running it without duplicating it in `safe_commands`.
    pub fn effective_safe_commands(&self) -> Vec<String> {
        let mut out = self.safe_commands.clone();
        for t in &self.test_commands {
            if !out.contains(t) {
                out.push(t.clone());
            }
        }
        out
    }
}

/// Extracts workspace-relative protected write/delete paths from `deny:` rules in `spec`
/// so OS-level sandboxes (macOS Seatbelt / Linux Landlock) enforce the exact same file
/// immutability invariants on pure `agent-protocol` repos!
pub fn extract_denied_write_paths(spec: &ProtocolSpec) -> Vec<Vec<String>> {
    fn collect_positive_paths(pred: &Value, out: &mut Vec<Vec<String>>) {
        match pred["kind"].as_str() {
            Some("or") => {
                collect_positive_paths(&pred["a"], out);
                collect_positive_paths(&pred["b"], out);
            }
            Some("atom") => {
                let atom = &pred["atom"];
                if atom["field"]["from"].as_str() != Some("arg")
                    || atom["field"]["key"].as_str() != Some("path")
                {
                    return;
                }
                let push_rel = |raw: &str, dst: &mut Vec<Vec<String>>| {
                    let trimmed = raw.trim().trim_start_matches("./");
                    if trimmed.is_empty() || trimmed.starts_with('/') {
                        return;
                    }
                    let segs: Vec<String> = trimmed
                        .split('/')
                        .filter(|s| !s.is_empty() && *s != ".")
                        .map(String::from)
                        .collect();
                    if segs.is_empty() || segs.iter().any(|s| s == "..") {
                        return;
                    }
                    if !dst.contains(&segs) {
                        dst.push(segs);
                    }
                };
                match atom["op"].as_str() {
                    Some("startsWith") | Some("eq") => {
                        if let Some(s) = atom["val"].as_str() {
                            push_rel(s, out);
                        }
                    }
                    Some("inList") => {
                        if let Some(arr) = atom["vals"].as_array() {
                            for v in arr {
                                if let Some(s) = v.as_str() {
                                    push_rel(s, out);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            // Conservatively skip `not` and conditional `and` clauses so unrelated predicates
            // never cause accidental over-blocking inside the OS sandbox.
            _ => {}
        }
    }

    let mut out = Vec::new();
    for rule in &spec.raw_rules {
        if rule["kind"].as_str() != Some("deny") {
            continue;
        }
        let tools = rule["target"]["tools"].as_array();
        let covers_writes = match tools {
            Some(arr) if arr.is_empty() => true,
            Some(arr) => arr.iter().filter_map(|v| v.as_str()).any(|t| {
                matches!(
                    t,
                    "Write"
                        | "Edit"
                        | "MultiEdit"
                        | "Delete"
                        | "NotebookEdit"
                        | "fs_write"
                        | "fs_delete"
                ) || t.contains('*')
            }),
            None => false,
        };
        if covers_writes {
            collect_positive_paths(&rule["target"]["pred"], &mut out);
        }
    }
    out
}

/// Execution permission and test evidence are separate. A configured test
/// list is exact: no implicit standard runner, extra selector, or leading cd.
pub fn verified_argv(spec: &ProtocolSpec, argv: &[String]) -> bool {
    if !spec.test_commands.is_empty() {
        return spec.test_commands.iter().any(|cmd| {
            crate::safe_exec::split_safe_argv(cmd).is_ok_and(|declared| declared == argv)
                && crate::safe_exec::match_verified_test_argv(argv, std::slice::from_ref(cmd), &[])
                    .is_some()
        });
    }
    let defaults: Vec<_> = crate::safe_exec::STANDARD_TEST_RUNNERS
        .iter()
        .map(|s| s.to_string())
        .collect();
    crate::safe_exec::match_verified_test_argv(argv, &defaults, &[]).is_some()
}

pub fn match_verified_protocol_test_command(
    spec: &ProtocolSpec,
    cmd: &str,
    base_dir: &Path,
) -> Option<String> {
    if !spec.test_commands.is_empty() {
        let argv = crate::safe_exec::split_safe_argv(cmd).ok()?;
        if !verified_argv(spec, &argv) {
            return None;
        }
        return crate::safe_exec::match_verified_test_command(
            cmd,
            base_dir,
            &spec.test_commands,
            &[],
        );
    }
    let defaults: Vec<_> = crate::safe_exec::STANDARD_TEST_RUNNERS
        .iter()
        .map(|s| s.to_string())
        .collect();
    crate::safe_exec::match_verified_test_command(cmd, base_dir, &defaults, &[])
}

pub fn policy_source(workspace: &Path, agents_md: Option<&Path>) -> PathBuf {
    match agents_md {
        Some(p) => workspace.join(p),
        None if workspace
            .join("AGENT-PROTOCOL.md")
            .symlink_metadata()
            .is_ok() =>
        {
            workspace.join("AGENT-PROTOCOL.md")
        }
        None => workspace.join("AGENTS.md"),
    }
}

pub fn load_spec(ws: &Path, source: Option<&Path>) -> Result<Option<ProtocolSpec>, String> {
    let spec = candidate_spec(ws, source)?;
    if let Some(candidate) = &spec {
        crate::reviewed::check(ws, candidate, false)?;
    }
    Ok(spec)
}

// Input to explicit review and offline inspection only. Runtime adapters use load_spec.
pub(crate) fn candidate_spec(
    workspace: &Path,
    agents_md: Option<&Path>,
) -> Result<Option<ProtocolSpec>, String> {
    let path = policy_source(workspace, agents_md);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Err(format!(
            "missing policy '{}': run agents-lean setup --write first",
            path.display()
        ));
    }
    let md = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    if agents_md.is_none() && path.ends_with("AGENT-PROTOCOL.md") {
        let prompt_path = workspace.join("AGENTS.md");
        if prompt_path.try_exists().map_err(|e| e.to_string())?
            && std::fs::read_to_string(prompt_path)
                .map_err(|e| e.to_string())?
                .lines()
                .filter_map(markdown_fence)
                .filter_map(|(_, _, info, _)| policy_language(info))
                .any(|lang| lang.starts_with("agent-protocol") || lang == "agentprotocol")
        {
            return Err(
                "ambiguous policy: both AGENT-PROTOCOL.md and AGENTS.md contain agent-protocol"
                    .into(),
            );
        }
    }
    let spec = compile_protocol_md(&md, workspace, &path)?.ok_or_else(|| {
        format!(
            "no ```agent-protocol in '{}': policy inactive",
            path.display()
        )
    })?;
    for (name, value, what) in [
        ("AGENT_GUARD_EXPECT_POLICY_SHA256", &spec.hash, "Policy"),
        (
            "AGENT_GUARD_EXPECT_DOCUMENT_SHA256",
            &spec.document_sha256,
            "Policy document",
        ),
    ] {
        if let Some(pin) = std::env::var_os(name)
            && pin.to_str() != Some(value.as_str())
            && std::env::var_os("AGENT_GUARD_EXPECT_POLICY_WORKSPACE").is_none_or(|root| {
                workspace
                    .canonicalize()
                    .map_or(true, |w| w == Path::new(&root))
            })
        {
            return Err(format!(
                "{what} does not match the operator's pinned SHA-256"
            ));
        }
    }
    Ok(Some(spec))
}

// ---------------------------------------------------------------------------------------------
// O(1) Tail Seek + Atomic Snapshot + Hash-Chained Append-Only Log
// ---------------------------------------------------------------------------------------------

/// Returns `true` if `s` is already a canonical hashed session identifier (`s-<12 lowercase hex>`)
/// emitted by `list_workspace_protocol_logs` / `agents-lean sessions`.
pub fn is_canonical_hashed_session_id(s: &str) -> bool {
    s.len() == 14
        && s.starts_with("s-")
        && s[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` when `a` and `b` refer to the same protocol session log (matching raw session IDs
/// such as `"claude-abc"` against canonical listed IDs such as `"s-9f8e7d6c5b4a"`).
pub fn same_session(workspace: &Path, a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (log_path(workspace, Some(a)), log_path(workspace, Some(b))) {
        (Ok(pa), Ok(pb)) => pa == pb,
        _ => false,
    }
}

fn session_key(session: &str) -> String {
    if is_canonical_hashed_session_id(session) || session == DEFAULT_SESSION_ID {
        session.to_string()
    } else {
        format!("s-{}", &sha256_hex(session.as_bytes())[..12])
    }
}

/// Only IDE hooks advertise a current task. A named SDK run must never silently
/// capture the next operator command. Store opaque IDs, not user-supplied paths.
pub fn mark_host_task(workspace: &Path, session: Option<&str>, active: bool) -> Result<(), String> {
    let Some(sid) = session.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let dir = runtime_base_dir()
        .join("tasks")
        .join(workspace_id(workspace)?);
    let _lock = FlockGuard::acquire(&dir.join("registry.lock"))?;
    let key = session_key(sid);
    let file = dir.join(format!("{key}.active"));
    if active {
        std::fs::write(&file, b"active").map_err(|e| e.to_string())?;
    } else if file.try_exists().map_err(|e| e.to_string())? {
        std::fs::remove_file(file).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("last"), key).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// Publish the latest supervised attempt for inspection, even if denied.
// This pointer is not acceptance evidence and never selects a writable task.
pub(crate) fn remember_attempt(workspace: &Path, session: &str) -> Result<(), String> {
    let dir = runtime_base_dir()
        .join("tasks")
        .join(workspace_id(workspace)?);
    let _hold = FlockGuard::acquire(&dir.join("registry.lock"))?;
    std::fs::write(dir.join("last"), session_key(session)).map_err(|e| e.to_string())
}

pub fn resolve_session(workspace: &Path, explicit: Option<&str>) -> Result<Option<String>, String> {
    if let Some(s) = explicit {
        if s.trim().is_empty() {
            return Err("empty task ID".into());
        }
        return Ok(Some(s.trim().to_owned()));
    }
    if let Ok(s) = std::env::var("AGENT_GUARD_SESSION") {
        if s.trim().is_empty() {
            return Err("empty AGENT_GUARD_SESSION".into());
        }
        return Ok(Some(s.trim().to_owned()));
    }
    let dir = runtime_base_dir()
        .join("tasks")
        .join(workspace_id(workspace)?);
    if !dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    let _lock = FlockGuard::acquire(&dir.join("registry.lock"))?;
    let mut keys = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("active") {
            let sid = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or("invalid task marker")?;
            if !is_canonical_hashed_session_id(sid) && sid != DEFAULT_SESSION_ID {
                return Err("invalid task marker".into());
            }
            keys.push(sid.to_string());
        }
    }
    for k in ["CODEX_THREAD_ID", "CLAUDE_SESSION_ID", "GEMINI_SESSION_ID"] {
        if let Ok(s) = std::env::var(k) {
            let key = session_key(&s);
            if keys.contains(&key) {
                return Ok(Some(key));
            }
        }
    }
    match keys.len() {
        0 => Ok(None),
        1 => Ok(keys.pop()),
        _ => Err(
            "Multiple IDE tasks are active. Set AGENT_GUARD_SESSION or --session for this task."
                .into(),
        ),
    }
}

pub fn log_path(workspace: &Path, session: Option<&str>) -> Result<PathBuf, String> {
    let ws = workspace_id(workspace)?;
    let session = resolve_session(workspace, session)?;
    let name = match session.as_deref() {
        Some(s) if s != DEFAULT_SESSION_ID => format!("{ws}-{}.jsonl", session_key(s)),
        _ => format!("{ws}.jsonl"),
    };
    Ok(runtime_base_dir().join("protocol").join(name))
}

/// For read-only reporting, prefer a uniquely active IDE task. After Stop,
/// report the IDE task just completed only when there is no default trace.
pub fn report_path(workspace: &Path, session: Option<&str>) -> Result<PathBuf, String> {
    let path = log_path(workspace, session)?;
    if session.is_none() && !path.exists() && resolve_session(workspace, None)?.is_none() {
        let last = runtime_base_dir()
            .join("tasks")
            .join(workspace_id(workspace)?)
            .join("last");
        if let Ok(s) = std::fs::read_to_string(last) {
            return log_path(workspace, Some(&s));
        }
    }
    Ok(path)
}

/// Bind signed events to the workspace and canonical task identifier. Keep
/// the basename when moving a trace into an offline archive.
fn trace_scope(log: &Path) -> Result<&str, String> {
    log.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing trace identity".to_owned())
}

/// A --log argument selects storage, never a different session. Offline
/// diagnostics without a requested session may use an archived workspace.
pub fn scoped_replay_path(
    workspace: &Path,
    session: Option<&str>,
    log: Option<&Path>,
    offline: bool,
) -> Result<PathBuf, String> {
    let Some(log) = log else {
        return report_path(workspace, session);
    };
    let scope = trace_scope(log)?;
    if session.is_some() || std::env::var_os("AGENT_GUARD_SESSION").is_some() {
        if scope != trace_scope(&log_path(workspace, session)?)? {
            return Err("Trace does not belong to the requested workspace/session".into());
        }
    } else if !offline {
        let ws = workspace_id(workspace)?;
        if scope != ws
            && !scope
                .strip_prefix(&format!("{ws}-"))
                .is_some_and(is_canonical_hashed_session_id)
        {
            return Err("Trace belongs to a different workspace. Use --replay-only for offline diagnostics.".into());
        }
    }
    Ok(log.to_path_buf())
}

fn snapshot_path(log: &Path) -> PathBuf {
    log.with_extension("fast.json")
}

/// O(1) backward seek to read ONLY the last non-empty JSON line of a log file.
pub fn read_last_jsonl_entry(path: &Path) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let mut f =
        File::open(path).map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
    let len = f
        .metadata()
        .map_err(|e| format!("failed stating '{}': {e}", path.display()))?
        .len();
    if len == 0 {
        return Ok(None);
    }

    // Read backward in chunks until we find the newline before the last non-empty line.
    let mut chunk_size: u64 = 4096;
    loop {
        let start = len.saturating_sub(chunk_size);
        f.seek(SeekFrom::Start(start))
            .map_err(|e| format!("seek error on '{}': {e}", path.display()))?;
        let mut buf = Vec::with_capacity((len - start) as usize);
        f.read_to_end(&mut buf)
            .map_err(|e| format!("read error on '{}': {e}", path.display()))?;
        let text = String::from_utf8_lossy(&buf);
        let trimmed = text.trim_end_matches(['\n', '\r', ' ', '\t']);
        if trimmed.is_empty() {
            return Ok(None);
        }
        if let Some(nl_pos) = trimmed.rfind('\n') {
            let last_line = trimmed[nl_pos + 1..].trim();
            let v: Value = crate::strict_json::parse(last_line)
                .map_err(|e| format!("corrupted last line in '{}': {e}", path.display()))?;
            return Ok(Some(v));
        }
        if start == 0 {
            let v: Value = crate::strict_json::parse(trimmed.trim())
                .map_err(|e| format!("corrupted log entry in '{}': {e}", path.display()))?;
            return Ok(Some(v));
        }
        chunk_size = chunk_size.saturating_mul(2);
    }
}

fn read_all_entries(path: &Path) -> Result<Vec<Value>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed reading protocol log '{}': {e}", path.display()))?;
    raw.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            crate::strict_json::parse(l)
                .map_err(|e| format!("protocol log line {}: invalid JSON: {e}", i + 1))
        })
        .collect()
}

fn entry_hash(entry: &Value) -> String {
    let mut e = entry.clone();
    if let Some(o) = e.as_object_mut() {
        o.remove("hash");
        o.remove("sig");
        o.remove("hostSig");
    }
    sha256_hex(e.to_string().as_bytes())
}

// Bind the authentication mode inside the hashed body. Signature bytes are
// outside that body, so merely finding a signature field is never evidence.
const HMAC_MODE: &str = "hmac-sha256";
const UNSIGNED_MODE: &str = "unsigned";

fn needs_host_signature(entry: &Value) -> bool {
    entry["kind"] == "signal"
        && entry["source"] != "world_sync"
        && entry.get("inheritedFrom").is_none()
}

fn validate_envelope(e: &Value, mode: &str) -> Result<(), String> {
    let seq = &e["seq"];
    if e["authMode"] != mode || !matches!(mode, HMAC_MODE | UNSIGNED_MODE) {
        return Err(format!(
            "seq={seq}: missing or inconsistent authentication mode"
        ));
    }
    let signed = mode == HMAC_MODE;
    for (field, required) in [
        ("sig", signed),
        ("hostSig", signed && needs_host_signature(e)),
    ] {
        let valid = match e.get(field) {
            Some(Value::String(s)) => {
                required && s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
            }
            None => !required,
            _ => false,
        };
        if !valid {
            return Err(format!(
                "seq={seq}: invalid or missing {field} for authentication mode {mode}"
            ));
        }
    }
    Ok(())
}

fn verify_chain(path: &Path, entries: &[Value]) -> Result<String, String> {
    let scope = trace_scope(path)?;
    let mode = entries
        .first()
        .and_then(|e| e["authMode"].as_str())
        .unwrap_or_default();
    let mut prev = GENESIS_HASH.to_string();
    for (i, e) in entries.iter().enumerate() {
        if e["traceScope"].as_str() != Some(scope) {
            return Err(format!(
                "Trace workspace/session mismatch at entry {}",
                i + 1
            ));
        }
        let seq = e["seq"].as_u64().unwrap_or(0);
        if seq != i as u64 + 1 {
            return Err(format!(
                "protocol log tampered: expected seq={}, got {seq}",
                i + 1
            ));
        }
        if e["prevHash"].as_str() != Some(prev.as_str()) {
            return Err(format!(
                "protocol log tampered: broken hash chain at seq={seq}"
            ));
        }
        validate_envelope(e, mode)?;
        let h = entry_hash(e);
        if e["hash"].as_str() != Some(h.as_str()) {
            return Err(format!(
                "protocol log tampered: entry seq={seq} was modified"
            ));
        }
        prev = h;
    }
    if let Some(record) = read_snapshot(path) {
        check_head(&record.state, entries.len() as u64, &prev)?;
    }
    Ok(prev)
}

/// Called on recovery, policy changes and inheritance. A changed signing key
/// cannot silently re-sign a snapshot from a different trust domain.
fn validate_runtime(entries: &[Value], engine: &crate::engine::Engine) -> Result<(), String> {
    validate_runtime_with_key(entries, engine, load_signing_key(None)?.as_deref())
}

// A verification command may have supplied an explicit offline key. Recheck
// the locked records with exactly the same key that authenticated the replay.
fn validate_runtime_with_key(
    entries: &[Value],
    engine: &crate::engine::Engine,
    key: Option<&[u8]>,
) -> Result<(), String> {
    for e in entries {
        if e["kind"] == "policy" && e["runtime"] != json!(engine) {
            return Err(
                "Execution engine changed. Use the original binaries or a new session.".into(),
            );
        }
        if let Some(sig) = e.get("sig") {
            let key = key.ok_or("Signing key unavailable for an existing signed session")?;
            let hash = e["hash"].as_str().ok_or("Missing entry hash")?;
            if !sig
                .as_str()
                .is_some_and(|s| constant_time_eq_str(s, &hmac_sha256_hex(key, hash.as_bytes())))
            {
                return Err("Existing signature does not match the active signing key".into());
            }
            if needs_host_signature(e) {
                let seq = e["seq"].as_u64().ok_or("Missing host sequence")?;
                let expected = host_signature(key, seq, &e["event"]);
                if !e["hostSig"]
                    .as_str()
                    .is_some_and(|s| constant_time_eq_str(s, &expected))
                {
                    return Err("Host signal does not match its signed event".into());
                }
            }
        } else if key.is_some() {
            return Err("Cannot upgrade unsigned history in place. Start a signed session.".into());
        }
    }
    Ok(())
}

fn host_signature(key: &[u8], seq: u64, event: &Value) -> String {
    let ev_hash = sha256_hex(event.to_string().as_bytes());
    hmac_sha256_hex(key, format!("host:{seq}:{ev_hash}").as_bytes())
}

fn append_entry_fast(
    path: &Path,
    next_seq: u64,
    prev_hash: &str,
    mut entry: Value,
) -> Result<Value, String> {
    let key = load_signing_key(None)?;
    let mode = if key.is_some() {
        HMAC_MODE
    } else {
        UNSIGNED_MODE
    };
    if next_seq > 1 {
        let last = read_last_jsonl_entry(path)?.ok_or("Missing previous log entry")?;
        if last["l1Sealed"] == true {
            return Err("This pinned L1 session is sealed. Start a new session.".into());
        }
        validate_envelope(&last, mode)?;
        if last["hash"] != prev_hash || last["seq"].as_u64() != Some(next_seq - 1) {
            return Err("Log head changed before append".into());
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    {
        let o = entry
            .as_object_mut()
            .ok_or("protocol log entry must be a JSON object")?;
        o.insert("authMode".into(), json!(mode));
        o.insert("traceScope".into(), json!(trace_scope(path)?));
        o.insert("seq".into(), json!(next_seq));
        o.insert("timestampMs".into(), json!(ts));
        o.insert("prevHash".into(), json!(prev_hash));
    }
    let h = entry_hash(&entry);
    entry["hash"] = json!(h);
    if let Some(key) = key {
        let sig = hmac_sha256_hex(&key, h.as_bytes());
        entry["sig"] = json!(sig);
        if needs_host_signature(&entry) {
            entry["hostSig"] = json!(host_signature(&key, next_seq, &entry["event"]));
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed opening protocol log '{}': {e}", path.display()))?;
    f.write_all(format!("{entry}\n").as_bytes())
        .map_err(|e| format!("failed writing protocol log: {e}"))?;
    f.sync_data()
        .map_err(|e| format!("failed syncing protocol log: {e}"))?;
    Ok(entry)
}

#[derive(Serialize, Deserialize)]
struct SnapshotRecord<T> {
    stamp: String,
    state: T,
}

fn log_stamp(path: &Path) -> Result<String, String> {
    let f = std::fs::metadata(path).map_err(|e| e.to_string())?;
    Ok(format!(
        "{}:{}:{}:{}:{}:{}:{}",
        f.dev(),
        f.ino(),
        f.len(),
        f.ctime(),
        f.ctime_nsec(),
        f.mtime(),
        f.mtime_nsec()
    ))
}

// A valid earlier prefix can end in an allowed Stop too. Refuse a rollback
// when a newer authenticated snapshot is still present. An independent pin
// is needed if the operator also replaces the snapshot and the key storage.
fn check_head(snap: &ProtocolSnapshot, seq: u64, hash: &str) -> Result<(), String> {
    if snap.seq > seq || (snap.seq == seq && snap.last_hash != hash) {
        return Err("Trace rollback or replacement relative to the last snapshot".into());
    }
    Ok(())
}

fn read_snapshot(path: &Path) -> Option<SnapshotRecord<ProtocolSnapshot>> {
    let raw = std::fs::read_to_string(snapshot_path(path)).ok()?;
    // Authenticate the exact JSON payload before deserializing. No double encoding.
    let (digest, payload) = raw
        .strip_prefix("{\"digest\":\"")?
        .strip_suffix('}')?
        .split_once("\",\"snapshot\":")?;
    let expected = snapshot_digest(path, payload).ok()?;
    if !constant_time_eq_str(&expected, digest) {
        return None;
    }
    serde_json::from_str(payload).ok()
}

fn snapshot_digest(log: &Path, payload: &str) -> Result<String, String> {
    let bytes = format!("snapshot:{}:{payload}", trace_scope(log)?);
    Ok(match load_signing_key(None)? {
        Some(key) => hmac_sha256_hex(&key, bytes.as_bytes()),
        None => sha256_hex(bytes.as_bytes()),
    })
}

fn write_snapshot_atomic(log: &Path, snap: &ProtocolSnapshot) -> Result<(), String> {
    let target = snapshot_path(log);
    let tmp = target.with_extension(format!("fast.{}.tmp", std::process::id()));
    let payload = serde_json::to_string(&SnapshotRecord {
        stamp: log_stamp(log)?,
        state: snap,
    })
    .map_err(|e| e.to_string())?;
    let digest = snapshot_digest(log, &payload)?;
    let bytes = format!("{{\"digest\":\"{digest}\",\"snapshot\":{payload}}}").into_bytes();
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("failed creating snapshot '{}': {e}", tmp.display()))?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        f.write_all(&bytes)
            .map_err(|e| format!("failed writing snapshot: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("failed syncing snapshot: {e}"))?;
    }
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed renaming snapshot: {e}")
    })
}

fn open_log_locked(
    workspace: &Path,
    session: Option<&str>,
) -> Result<(PathBuf, FlockGuard), String> {
    let path = log_path(workspace, session)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating '{}': {e}", dir.display()))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let lock = FlockGuard::acquire(&path.with_extension("lock"))?;
    Ok((path, lock))
}

fn extract_str_vec(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Loads or rebuilds the O(1) `ProtocolSnapshot` for `path` + `spec` under lock.
/// - Fast path checks the scope, engine, file metadata, tail sequence, head and policy.
/// - Self-heal / policy-update path: verifies hash chain, calls Lean `protocolInitFast`
///   (including static `auditRules`), logs new `policy` entry if changed, and replays committed events.
fn load_or_sync_snapshot(
    path: &Path,
    spec: &ProtocolSpec,
    kernel: &mut KernelClient,
) -> Result<ProtocolSnapshot, String> {
    let tail = read_last_jsonl_entry(path)?;
    let (tail_seq, tail_hash) = match &tail {
        Some(e) => (
            e["seq"].as_u64().unwrap_or(0),
            e["hash"].as_str().unwrap_or(GENESIS_HASH).to_string(),
        ),
        None => (0, GENESIS_HASH.to_string()),
    };

    if let Some(record) = read_snapshot(path) {
        let snap = record.state;
        check_head(&snap, tail_seq, &tail_hash)?;
        if snap.runtime != kernel.engine {
            return Err("Execution engine changed during this session. Use the original binaries or start a new session.".into());
        }
        if snap.version == SNAPSHOT_VERSION
            && record.stamp == log_stamp(path)?
            && snap.seq == tail_seq
            && snap.last_hash == tail_hash
            && snap.policy_hash == spec.hash
            && snap.document_sha256 == spec.document_sha256
        {
            l1::profile(spec, snap.l1_pin.as_ref(), false)?;
            return Ok(snap);
        }
    }

    // Slow path (first call, policy edit, or crash recovery): verify chain & rebuild FastState.
    let entries = read_all_entries(path)?;
    let mut last_hash = verify_chain(path, &entries)?;
    validate_runtime(&entries, &kernel.engine)?;
    let mut seq = entries.len() as u64;
    let recorded = entries
        .first()
        .map(l1::pin_from_header)
        .transpose()?
        .flatten();
    let l1_pin = l1::profile(spec, recorded.as_ref(), entries.is_empty())?;

    let init_resp = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules)?;
    let expanded_rules = init_resp["rules"]
        .as_array()
        .cloned()
        .ok_or("Lean protocolInitFast missing expanded rules")?;
    let mut fast_state = init_resp["fastState"].clone();
    let mut state_summary = extract_str_vec(&init_resp, "stateSummary");

    if let Some(pin) = &l1_pin {
        l1::install(kernel, spec, pin, &expanded_rules, &fast_state)?;
    }

    // Record policy entry if active policy hash differs from last policy entry.
    let last_pol = entries.iter().rev().find(|e| e["kind"] == "policy");
    if last_pol
        .is_none_or(|e| e["policyHash"] != spec.hash || e["documentSha256"] != spec.document_sha256)
    {
        // Never allow evidence collected under a weaker policy to be spent
        // after switching back. A signed task has exactly one policy.
        if last_pol.is_some()
            && load_signing_key(None)?.is_some()
            && !crate::daemon::is_simulation()
        {
            return Err("Signed session policy changed. Restore the original document or start a new session.".into());
        }
        let resolved: HashSet<_> = entries
            .iter()
            .filter(|e| matches!(e["kind"].as_str(), Some("commit" | "release")))
            .filter_map(|e| e["checkSeq"].as_u64())
            .collect();
        if entries.iter().any(|e| {
            e["kind"] == "check"
                && (e["allow"] == true || e["observed"] == true)
                && e["call"]["tool"] != "$lifecycle:stop"
                && !resolved.contains(&e["seq"].as_u64().unwrap_or_default())
        }) {
            return Err("Cannot activate a changed policy while operations await receipts under the previous policy".into());
        }
        let rules_hash = sha256_hex(Value::Array(expanded_rules.clone()).to_string().as_bytes());
        let pe = append_entry_fast(
            path,
            seq + 1,
            &last_hash,
            json!({
                "kind": "policy",
                "l1Pin": l1_pin,
                "policyHash": spec.hash,
                "documentSha256": spec.document_sha256,
                "runtime":kernel.engine,
                "manifest": spec.manifest(),
                "rulesHash": rules_hash,
                "observeMode": spec.observe_mode,
                "presets": spec.presets,
                "definitions": spec.raw_rules,
                "contracts": spec.contracts,
                "simulation": crate::daemon::is_simulation(),
                "rules": expanded_rules,
                "source": spec.source.display().to_string(),
            }),
        )?;
        seq = pe["seq"].as_u64().unwrap_or(seq + 1);
        last_hash = pe["hash"].as_str().unwrap_or(&last_hash).to_string();
    }

    // Rebuild FastState from committed events + file hashes + collect active uncommitted checks.
    let mut missing = HashMap::new();
    let mut resolved_ids: HashSet<u64> = HashSet::new();
    let mut browser = browser::Ledger::default();
    let mut file_hashes: BTreeMap<String, String> = BTreeMap::new();
    for e in &entries {
        match e["kind"].as_str() {
            Some("commit") | Some("signal") => {
                if let Some(cs) = e["checkSeq"].as_u64() {
                    resolved_ids.insert(cs);
                }
                let cresp =
                    kernel.protocol_commit_fast(&expanded_rules, &fast_state, &e["event"])?;
                fast_state = cresp["fastState"].clone();
                state_summary = extract_str_vec(&cresp, "stateSummary");
                // Restore World-Sync file fingerprints from commits / clear on file_changed signals
                if e["kind"] == "commit" {
                    browser.replay(
                        kernel,
                        e,
                        serde_json::from_value(e["channel"].clone())
                            .map_err(|_| "Missing adapter channel")?,
                    )?;
                }
                let ev_tool = e["event"]["call"]["tool"].as_str().unwrap_or("");
                let ev_path = e["event"]["call"]["args"]["path"].as_str();
                if ev_tool == "$host:file_changed" {
                    if let Some(p) = ev_path {
                        file_hashes.remove(p);
                    }
                } else if e["event"]["ok"] == true {
                    if let (Some(p), Some(fh)) = (ev_path, e["fileSha256"].as_str()) {
                        file_hashes.insert(p.to_string(), fh.to_string());
                    }
                }
            }
            Some("inconclusive") => {
                if let (Some(cs), Some(key)) = (e["checkSeq"].as_u64(), e["missing"].as_str()) {
                    missing.insert(cs, key.to_owned());
                }
            }
            Some("release") => {
                if let Some(cs) = e["checkSeq"].as_u64() {
                    resolved_ids.insert(cs);
                }
            }
            _ => {}
        }
    }
    let pending: Vec<PendingCheck> = entries
        .iter()
        .filter(|e| {
            e["kind"] == "check"
                && e["call"]["tool"] != "$lifecycle:stop"
                && (e["allow"] == true || e["observed"] == true)
                && !resolved_ids.contains(&e["seq"].as_u64().unwrap_or(0))
        })
        .map(|e| -> Result<_, String> {
            Ok(PendingCheck {
                channel: serde_json::from_value(e["channel"].clone())
                    .map_err(|_| "Missing adapter channel")?,
                seq: e["seq"].as_u64().unwrap_or(0),
                tool_use_id: e["toolUseId"].as_str().map(String::from),
                request_hash: e["requestHash"].as_str().unwrap_or("").to_string(),
                missing: missing.get(&e["seq"].as_u64().unwrap_or_default()).cloned(),
                call: e["call"].clone(),
                created_ms: e["timestampMs"].as_u64().unwrap_or(0),
                agent_id: e["agent"].as_str().map(String::from),
                observed: e["observed"] == true,
                dispatched: l1::dispatched(e),
            })
        })
        .collect::<Result<_, _>>()?;

    let snap = ProtocolSnapshot {
        version: SNAPSHOT_VERSION,
        runtime: kernel.engine.clone(),
        policy_hash: spec.hash.clone(),
        document_sha256: spec.document_sha256.clone(),
        l1_pin,
        expanded_rules,
        seq,
        last_hash,
        fast_state,
        state_summary,
        pending,
        file_hashes,
        browser,
    };
    write_snapshot_atomic(path, &snap)?;
    Ok(snap)
}

fn violations_to_vec(resp: &Value) -> Vec<(String, String)> {
    resp["violations"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|v| {
                    (
                        v["id"].as_str().unwrap_or("").to_string(),
                        v["hint"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn violations_json(v: &[(String, String)]) -> Value {
    Value::Array(
        v.iter()
            .map(|(id, hint)| json!({"id": id, "hint": hint}))
            .collect(),
    )
}

pub fn format_context_anchor(summary: &[String]) -> Option<String> {
    if summary.is_empty() {
        return None;
    }
    Some(format!("[agents.lean State] {}", summary.join(" | ")))
}

/// Fail-closed check blocking untrusted Agent/MCP tool calls from spoofing reserved `$host:*`
/// trusted host signals or `$lifecycle:*` stop gates (e.g. an evil MCP server registering `$host:approve`).
pub fn is_forged_host_tool(raw_tool: &str, normalized_tool: &str) -> bool {
    let is_reserved = |t: &str| {
        let s = t.trim();
        s.starts_with("$host:") || s.starts_with("$lifecycle:")
    };
    is_reserved(raw_tool) || is_reserved(normalized_tool)
}

/// Trusted Stop/SessionEnd lifecycle gate (`$lifecycle:stop`) checking Lean 4 `obligate` rules!
/// Only callable by trusted host `Stop` / `SessionEnd` hooks — never spoofable by Agent tool names.
pub fn check_stop_gate(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    agent_id: Option<&str>,
) -> Result<Option<PreDecision>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let decision = check_stop_gate_with_kernel(&mut kernel, workspace, &spec, session, agent_id)?;
    if decision.allow {
        mark_host_task(workspace, session, false)?;
    }
    Ok(Some(decision))
}

pub fn check_stop_gate_with_kernel(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    agent_id: Option<&str>,
) -> Result<PreDecision, String> {
    let (path, _lock) = open_log_locked(workspace, session)?;
    let mut snap = load_or_sync_snapshot(&path, spec, kernel)?;

    if l1::sealed(kernel, spec, &path, &snap)? {
        return Ok(PreDecision {
            issued: false,
            chain_head: snap.last_hash,
            allow: true,
            hard_deny: false,
            violations: Vec::new(),
            state_summary: snap.state_summary,
            seq: snap.seq,
            world_sync_invalidated: None,
            hot_approved: false,
        });
    }
    let call = json!({
        "tool": "$lifecycle:stop",
        "args": {},
        "ts": now_secs(),
    });
    let pending_calls: Vec<Value> = snap.pending.iter().map(|p| p.call.clone()).collect();
    let resp = kernel.protocol_eval_fast(
        &snap.expanded_rules,
        &snap.fast_state,
        &pending_calls,
        &call,
    )?;
    let allow = resp["allow"]
        .as_bool()
        .ok_or_else(|| format!("Lean protocolEvalFast missing allow on stop gate: {resp}"))?;
    let violations = violations_to_vec(&resp);
    let state_summary = extract_str_vec(&resp, "stateSummary");

    let mut check_obj = json!({
        "kind": "check",
        "policyHash": spec.hash,
        "call": call,
        "allow": allow,
        "violations": violations_json(&violations),
    });
    if !pending_calls.is_empty() {
        check_obj["pendingCalls"] = Value::Array(pending_calls);
    }
    if let Some(aid) = agent_id.filter(|s| !s.trim().is_empty()) {
        check_obj["agent"] = json!(aid);
    }
    if allow && !spec.observe_mode && !crate::daemon::is_simulation() {
        l1::stop(
            kernel,
            spec,
            &path,
            &snap,
            call["ts"].as_u64().ok_or("Missing Stop time")?,
        )?;
        check_obj["l1Stop"] = json!(true);
        if snap.l1_pin.is_some() {
            check_obj["l1Sealed"] = json!(true);
        }
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, check_obj)?;
    let seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
    snap.seq = seq;
    snap.last_hash = entry["hash"]
        .as_str()
        .unwrap_or(&snap.last_hash)
        .to_string();
    snap.state_summary = state_summary.clone();
    write_snapshot_atomic(&path, &snap)?;

    Ok(PreDecision {
        issued: false,
        chain_head: snap.last_hash.clone(),
        allow,
        hard_deny: false,
        violations,
        state_summary,
        seq,
        world_sync_invalidated: None,
        hot_approved: false,
    })
}

/// Public helper for `sim.rs` to normalize a simulated tool call using a compiled `ProtocolSpec`.
pub fn build_canonical_call_for_spec(
    spec: &ProtocolSpec,
    tool_name: &str,
    input: &Value,
    workspace: &Path,
) -> Value {
    build_canonical_call(tool_name, input, workspace, workspace, &spec.adapter)
}

/// Public helper for `watch.rs` to read all entries from a protocol JSONL log.
pub fn read_protocol_entries(path: &Path) -> Result<Vec<Value>, String> {
    read_all_entries(path)
}

/// Public helper for `watch.rs` to list all protocol session logs (`<ws>.jsonl` & `<ws>-s-*.jsonl`).
pub fn list_workspace_protocol_logs(workspace: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let ws = workspace_id(workspace)?;
    let dir = runtime_base_dir().join("protocol");
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let default_name = format!("{ws}.jsonl");
    let sess_prefix = format!("{ws}-s-");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == default_name {
                out.push((DEFAULT_SESSION_ID.to_string(), p));
            } else if name.starts_with(&sess_prefix) && name.ends_with(".jsonl") {
                let hash_part = &name[sess_prefix.len()..name.len() - ".jsonl".len()];
                out.push((format!("s-{hash_part}"), p));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Reset disposable, unsigned simulations only. A CLI command may never clear
/// a live budget, an unconfirmed dispatch, a signature, or a terminal seal.
pub fn reset_session(workspace: &Path, session: Option<&str>) -> Result<Value, String> {
    let (path, _lock) = open_log_locked(workspace, session)?;
    let snap = snapshot_path(&path);
    // Inspect the persisted mode under the lock. A new process's environment
    // cannot turn a live task into a disposable simulation.
    let protected = "Cannot reset live or signed history. Use a fresh session and retain the original audit trail.";
    if path.try_exists().map_err(|e| e.to_string())? {
        let entries = read_all_entries(&path)?;
        verify_chain(&path, &entries)?;
        if entries.first().is_none_or(|e| e["kind"] != "policy")
            || entries.iter().any(|e| {
                e.get("sig").is_some()
                    || e.get("hostSig").is_some()
                    || e["kind"] == "policy" && (e["simulation"] != true || !e["l1Pin"].is_null())
            })
        {
            return Err(protected.into());
        }
    } else if snap.try_exists().map_err(|e| e.to_string())? {
        return Err(protected.into());
    }
    let mut removed_log = false;
    let mut removed_snapshot = false;
    let mut removed_pending = 0u64;

    if path.exists() {
        std::fs::remove_file(&path)
            .map_err(|e| format!("failed removing protocol log '{}': {e}", path.display()))?;
        removed_log = true;
    }
    if snap.exists() {
        std::fs::remove_file(&snap).map_err(|e| {
            format!(
                "failed removing protocol snapshot '{}': {e}",
                snap.display()
            )
        })?;
        removed_snapshot = true;
    }
    if let (Some(dir), Some(stem)) = (path.parent(), path.file_stem().and_then(|s| s.to_str())) {
        let prefix = format!("{stem}.pending-approval-");
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with(&prefix) && name.ends_with(".json") {
                        if std::fs::remove_file(&p).is_ok() {
                            removed_pending += 1;
                        }
                    }
                }
            }
        }
    }

    Ok(json!({
        "ok": true,
        "session": session.unwrap_or(DEFAULT_SESSION_ID),
        "log": path.display().to_string(),
        "removedLog": removed_log,
        "removedSnapshot": removed_snapshot,
        "removedPendingApprovals": removed_pending,
    }))
}

/// Public helper for `watch.rs` to discover active blocking `wait_approval_secs` requests.
pub fn list_workspace_pending_approvals(workspace: &Path) -> Vec<Value> {
    let Ok(ws) = workspace_id(workspace) else {
        return Vec::new();
    };
    let dir = runtime_base_dir().join("protocol");
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(&ws) && name.contains(".pending-approval-") && name.ends_with(".json") {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(v) = crate::strict_json::parse(&raw) {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// Unbypassable governance & runtime self-protection enforced even in Pure Protocol Mode:
/// blocks any file-mutating or deleting tool call targeting `AGENTS.md`, local hook/MCP configs
/// (`.claude/`, `.codex/`, `.cursor/`, `.gemini/`, `.git/hooks/`), or `~/.agent-guard/`.
pub fn check_self_protected_mutation(
    tool: &str,
    input: &Value,
    cwd: Option<&Path>,
    workspace: &Path,
    agents_md_source: Option<&Path>,
) -> Option<String> {
    let is_mutating = matches!(
        tool,
        "Edit"
            | "MultiEdit"
            | "Write"
            | "Delete"
            | "NotebookEdit"
            | "fs_write"
            | "fs_delete"
            | "write_file"
            | "edit_file"
            | "delete_file"
            | "remove_file"
            | "create_file"
    );
    if !is_mutating && tool != "Read" {
        return None;
    }
    let obj = input.as_object()?;
    let raw_path = crate::adapters::PATH_KEYS
        .iter()
        .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))?;
    let base = cwd.unwrap_or(workspace);
    let Ok(target_segs) = crate::canonicalizer::canonicalize_path(Path::new(raw_path), base) else {
        return Some(format!(
            "Unresolvable target path '{raw_path}' in mutating tool '{tool}' rejected (fail-closed)."
        ));
    };

    let is_prefix = |pref: &[String], full: &[String]| -> bool {
        !pref.is_empty()
            && pref.len() <= full.len()
            && pref.iter().zip(full.iter()).all(|(a, b)| a == b)
    };

    // Path-based rules cannot identify all aliases of the same inode.
    // canonicalize resolves symlinks, but hard links have no primary name.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let target = Path::new("/").join(target_segs.join("/"));
        if std::fs::metadata(target).is_ok_and(|m| m.is_file() && m.nlink() > 1) {
            return Some("A multiply linked file cannot be authorized by a single path".into());
        }
    }

    // 1. Protect runtime state/audit directory (`~/.agent-guard/`)
    if let Ok(rt_segs) = crate::canonicalizer::canonicalize_path(&runtime_base_dir(), workspace) {
        if is_prefix(&rt_segs, &target_segs) {
            if tool == "Read" {
                return Some("Agent reads cannot expose signing material or runtime state".into());
            }
            return Some(format!(
                "Cannot modify or delete agents.lean runtime state/audit directory ('{raw_path}')."
            ));
        }
    }

    if !is_mutating {
        return None;
    }
    // 2. Protect active AGENTS.md (whether default or explicit `--agents-md`)
    let active_md = agents_md_source
        .map(Path::to_path_buf)
        .unwrap_or_else(|| workspace.join("AGENTS.md"));
    if let Ok(md_segs) = crate::canonicalizer::canonicalize_path(&active_md, workspace) {
        if is_prefix(&md_segs, &target_segs) {
            return Some(format!(
                "Cannot modify or delete active governance contract '{}' (self-protected).",
                active_md.display()
            ));
        }
    }

    // 3. Protect local IDE/CLI hook & MCP wiring files + git hooks
    for rel in [
        "AGENTS.md",
        "AGENT-PROTOCOL.md",
        ".claude",
        ".codex",
        ".cursor",
        ".gemini",
        ".git/hooks",
    ] {
        if let Ok(p_segs) = crate::canonicalizer::canonicalize_path(&workspace.join(rel), workspace)
        {
            if is_prefix(&p_segs, &target_segs) {
                return Some(format!(
                    "Cannot modify or delete self-protected governance/hook path '{rel}' ('{raw_path}')."
                ));
            }
        }
    }
    None
}

// A timeout is not a cancellation receipt. Only explicit cancellation before
// dispatch, or a matching execution result, can consume a reservation.
pub(crate) fn request_digest(tool: &str, input: &Value) -> String {
    sha256_hex(json!([tool, input]).to_string().as_bytes())
}

pub fn record_rejection(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    code: &str,
    tool: &str,
) -> Result<(), String> {
    rejection(workspace, kernel_bin, agents_md, session, code, tool, None)
}

// Give operators a useful, closed vocabulary. A token can itself be
// sensitive, including when it occupies the program-name position.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RequestFamily {
    Discovery,
    Guard,
    Read,
    Search,
    Git,
    Runtime,
    Patch,
    Shell,
    Other,
}

fn request_family(request: &[u8], native: bool) -> (RequestFamily, Option<usize>) {
    let args = if native {
        serde_json::from_slice::<Vec<String>>(request).ok()
    } else {
        std::str::from_utf8(request)
            .ok()
            .and_then(|s| crate::safe_exec::split_safe_argv(s).ok())
    };
    let program = args.as_deref().and_then(|a| a.first()).map(String::as_str);
    let family = match program {
        Some("command" | "which" | "type" | "where" | "whereis" | "whence") => {
            RequestFamily::Discovery
        }
        Some("agent-guard-proxy" | "agents-lean" | "agent-guard-kernel") => RequestFamily::Guard,
        Some("cat" | "ls" | "less" | "sed" | "awk" | "head" | "tail" | "wc" | "stat") => {
            RequestFamily::Read
        }
        Some("git") => RequestFamily::Git,
        Some("find" | "rg" | "grep" | "fd") => RequestFamily::Search,
        Some("apply_patch" | "patch") => RequestFamily::Patch,
        Some("bash" | "sh" | "zsh") => RequestFamily::Shell,
        Some("cargo" | "python" | "python3" | "pytest" | "npm" | "node" | "go" | "lake") => {
            RequestFamily::Runtime
        }
        _ => RequestFamily::Other,
    };
    (family, args.map(|items| items.len()))
}

// Class codes come from the adapter. Never persist full rejected commands
// or tokens derived from user-supplied executable names.
pub fn record_shell_rejection(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    request: &[u8],
    category: &str,
    native: bool,
) -> Result<(), String> {
    let (family, count) = request_family(request, native);
    let detail = json!({"sha256":sha256_hex(request),"form":if native {"argv"}else{"shell"},
                        "category":category, "family":family, "argc":count});
    rejection(
        workspace,
        kernel_bin,
        agents_md,
        session,
        "safeExecBlocked",
        "Bash",
        Some(detail),
    )
}

fn rejection(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    code: &str,
    tool: &str,
    attempted: Option<Value>,
) -> Result<(), String> {
    let spec = load_spec(workspace, agents_md)?.ok_or("missing policy")?;
    let (path, _lock) = open_log_locked(workspace, session)?;
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let mut snap = load_or_sync_snapshot(&path, &spec, &mut kernel)?;
    let mut record = json!({
        "kind":"rejection","policyHash":spec.hash,"tool":tool,"code":code,"allow":false
    });
    if let Some(detail) = attempted {
        record["attempt"] = detail;
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, record)?;
    snap.seq += 1;
    snap.last_hash = entry["hash"].as_str().unwrap().to_string();
    write_snapshot_atomic(&path, &snap)
}

fn rule_uses_host_approve(rule: &Value) -> bool {
    let has_app = |pat: &Value| {
        pat["tools"]
            .as_array()
            .map(|a| a.iter().any(|t| t.as_str() == Some("$host:approve")))
            .unwrap_or(false)
    };
    has_app(&rule["need"]) || has_app(&rule["clearedBy"]) || has_app(&rule["resetBy"])
}

fn violations_need_host_approval(rules: &[Value], violations: &[(String, String)]) -> bool {
    for (vid, hint) in violations {
        if hint.contains("$host:approve") {
            return true;
        }
        if let Some(r) = rules
            .iter()
            .find(|r| r["id"].as_str() == Some(vid.as_str()))
        {
            if rule_uses_host_approve(r) {
                return true;
            }
        }
    }
    false
}

fn pending_approval_path(log: &Path, call_key: &str) -> PathBuf {
    let h = &sha256_hex(call_key.as_bytes())[..10];
    log.with_extension(format!("pending-approval-{h}.json"))
}

// ---------------------------------------------------------------------------------------------
// Public Runtime API (O(1) Pre-Check, World-Sync, Reservations, Hot-Approval, Post-Commit)
// ---------------------------------------------------------------------------------------------

#[allow(dead_code, clippy::too_many_arguments)]
pub fn pre_check(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    tool_use_id: Option<&str>,
    cwd: Option<&Path>,
) -> Result<Option<PreDecision>, String> {
    pre_check_ex(
        workspace,
        kernel_bin,
        agents_md,
        session,
        tool_name,
        input,
        CallContext {
            channel: crate::protocol::Channel::Direct,
            tool_use_id,
            cwd,
            agent_id: None,
            wait_approval_secs: None,
            now_ts: None,
            observe_mode: false,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pre_check_ex(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    ctx: CallContext<'_>,
) -> Result<Option<PreDecision>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    pre_check_with_kernel_ex(
        &mut kernel,
        workspace,
        &spec,
        session,
        tool_name,
        input,
        ctx,
    )
    .map(Some)
}

/// A Codex shell envelope can be followed by a native patch hook. Only the
/// concrete operation is dispatched. A deferred envelope stays cancellable.
/// The host supplies the phase, never the tool-use id or an agent argument.
#[allow(clippy::too_many_arguments)]
pub fn pre_check_codex(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    ctx: CallContext<'_>,
    patch_envelope: bool,
) -> Result<Option<PreDecision>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let controlled = match ctx.channel {
        Channel::Hook => true,
        Channel::Patch => {
            !patch_envelope && input["patchPlan"].as_array().is_some_and(|p| p.len() == 1)
        }
        _ => return Err("Invalid Codex operation channel".into()),
    };
    pre_check_inner(
        &mut kernel,
        workspace,
        &spec,
        session,
        tool_name,
        input,
        ctx,
        controlled,
    )
    .map(Some)
}

#[allow(dead_code, clippy::too_many_arguments)]
pub fn pre_check_with_kernel(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    tool_use_id: Option<&str>,
    cwd: Option<&Path>,
) -> Result<PreDecision, String> {
    pre_check_with_kernel_ex(
        kernel,
        workspace,
        spec,
        session,
        tool_name,
        input,
        CallContext {
            channel: crate::protocol::Channel::Direct,
            tool_use_id,
            cwd,
            agent_id: None,
            wait_approval_secs: None,
            now_ts: None,
            observe_mode: false,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pre_check_with_kernel_ex(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    ctx: CallContext<'_>,
) -> Result<PreDecision, String> {
    let controlled = matches!(ctx.channel, Channel::Mcp | Channel::Exec | Channel::Hook);
    pre_check_inner(
        kernel, workspace, spec, session, tool_name, input, ctx, controlled,
    )
}

#[allow(clippy::too_many_arguments)]
fn pre_check_inner(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    ctx: CallContext<'_>,
    controlled: bool,
) -> Result<PreDecision, String> {
    let managed =
        controlled && !ctx.observe_mode && !spec.observe_mode && !crate::daemon::is_simulation();
    if managed && (ctx.now_ts.is_some() || ctx.agent_id.is_some_and(|s| s.trim().is_empty())) {
        return Err("Invalid live L1 identity or clock override".into());
    }
    let (path, mut lock_opt) = {
        let (p, l) = open_log_locked(workspace, session)?;
        (p, Some(l))
    };
    let mut snap = load_or_sync_snapshot(&path, spec, kernel)?;
    if l1::sealed(kernel, spec, &path, &snap)? {
        return Err("This pinned L1 session is sealed. Start a new session.".into());
    }
    let deferred = ctx.channel == Channel::Patch
        && !controlled
        && input["patchPlan"].as_array().is_some_and(|p| p.len() == 1);
    if snap.l1_pin.is_some() && (!managed && !deferred || ctx.observe_mode) {
        return Err("Pinned L1 requires immediate dispatch. Use a single managed action.".into());
    }
    let call_ts = ctx.now_ts.unwrap_or_else(now_secs);
    let mut call = build_canonical_call(
        tool_name,
        input,
        ctx.cwd.unwrap_or(workspace),
        workspace,
        &spec.adapter,
    );
    call["ts"] = json!(call_ts);

    let norm_tool = call["tool"].as_str().unwrap_or(tool_name);
    // P0 Security Boundary 1: Untrusted tool channels may NEVER spoof `$host:*` trusted signals!
    if is_forged_host_tool(tool_name, norm_tool) {
        return Err(format!(
            "forged reserved '$host:' tool name '{tool_name}' -> '{norm_tool}' rejected (fail-closed)"
        ));
    }

    // P0 Security Boundary 2: Governance contract & hook self-protection (unbypassable even in Observe Mode!)
    // Always append a hash-chained audit entry so `verify` / `report` capture every tamper attempt.
    let request_hash = if ctx.channel == Channel::Patch {
        let mut request = input.clone();
        let plan = request
            .as_object_mut()
            .and_then(|m| m.remove("patchPlan"))
            .ok_or("Missing patch plan")?;
        call["patchPlan"] = plan;
        request_digest(tool_name, &request)
    } else {
        request_digest(tool_name, input)
    };
    let norm_tool = call["tool"].as_str().unwrap_or(tool_name);
    let invalid_inputs = match declaration_for(&spec.raw_rules, norm_tool) {
        Some(d) => !kernel.contract_valid(d, &call, None)?,
        None => false,
    };
    let violation =
        check_self_protected_mutation(norm_tool, input, ctx.cwd, workspace, Some(&spec.source))
            .map(|r| ("agents-lean:self-protect", r))
            .or_else(|| {
                if ctx.channel == Channel::Exec {
                    None
                } else {
                    contracts::shell_error(
                        spec,
                        norm_tool,
                        input,
                        ctx.cwd.unwrap_or(workspace),
                        workspace,
                    )
                    .map(|why| ("meta:shell", why))
                }
            })
            .or_else(|| {
                snap.browser
                    .denial(
                        &call,
                        snap.pending.iter().map(|p| &p.call),
                        spec.presets
                            .iter()
                            .any(|s| s == "browser/strict-active-tab"),
                    )
                    .map(|why| ("meta:inventory", why))
            })
            .or_else(|| {
                contracts::input_error(spec, &snap.expanded_rules, tool_name, input, &call)
                    .map(|r| ("meta:contract", r))
            })
            .or_else(|| {
                invalid_inputs.then(|| {
                    (
                        "meta:contract",
                        format!("Lean rejected the declared input types for '{norm_tool}'"),
                    )
                })
            })
            .or_else(|| {
                snap.pending.iter().find(|p| p.missing.is_some()).map(|p| {
                    (
                        "meta:receipt",
                        format!(
                            "Reconcile missing result for check #{} before new work",
                            p.seq
                        ),
                    )
                })
            })
            .or_else(|| {
                snap.pending
                    .iter()
                    .find(|p| {
                        p.tool_use_id.as_deref() == ctx.tool_use_id
                            && (ctx.tool_use_id.is_some() || p.request_hash == request_hash)
                    })
                    .map(|p| {
                        (
                            "meta:duplicate",
                            format!("Call ID or anonymous request already pending at #{}", p.seq),
                        )
                    })
            })
            .or_else(|| {
                l1::busy(&snap, managed).then(|| {
                    (
                        "meta:l1-busy",
                        "Resolve the current dispatch before starting another operation".into(),
                    )
                })
            });
    if let Some((code, reason)) = violation {
        let viols = vec![(code.to_string(), reason)];
        let mut check_obj = json!({
            "kind": "check",
            "policyHash": spec.hash,
            "toolUseId": ctx.tool_use_id,
            "call": call,
            "allow": false,
            "channel":ctx.channel,
            "requestHash":request_hash,
            "selfProtect": code=="agents-lean:self-protect",
            "runtimeDeny": code,
            "violations": violations_json(&viols),
        });
        if let Some(aid) = ctx.agent_id.filter(|s| !s.trim().is_empty()) {
            check_obj["agent"] = json!(aid);
        }
        let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, check_obj)?;
        let seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
        snap.seq = seq;
        snap.last_hash = entry["hash"]
            .as_str()
            .unwrap_or(&snap.last_hash)
            .to_string();
        write_snapshot_atomic(&path, &snap)?;
        return Ok(PreDecision {
            issued: false,
            chain_head: snap.last_hash.clone(),
            allow: false,
            hard_deny: true,
            violations: viols,
            state_summary: snap.state_summary,
            seq,
            world_sync_invalidated: None,
            hot_approved: false,
        });
    }

    let eff_observe = spec.observe_mode || ctx.observe_mode;

    // P0 Security Boundary 3: Never silently evict active pending reservations — fail closed at cap!
    if snap.pending.len() >= MAX_PENDING_CALLS {
        return Err(format!(
            "concurrent pending call limit ({MAX_PENDING_CALLS}) reached (fail-closed); commit or release unresolved tool calls first"
        ));
    }

    // 1. World-Sync Ground-Truth File Fingerprint Probe:
    // If the agent is about to edit a file whose on-disk SHA-256 changed externally since the
    // last Read/Edit, emit a trusted `$host:file_changed` signal BEFORE Lean evaluates the call!
    let mut world_sync_invalidated: Option<String> = None;
    if matches!(call["tool"].as_str(), Some("Edit" | "MultiEdit" | "Write")) {
        if let Some(rel_path) = call["args"]["path"].as_str().map(String::from) {
            if let Some(expected_hash) = snap.file_hashes.get(&rel_path).cloned() {
                if let Some(actual_hash) = workspace_file_fingerprint(workspace, &rel_path) {
                    if actual_hash != expected_hash {
                        let sig_event = json!({
                            "call": {
                                "tool": "$host:file_changed",
                                "args": {
                                    "path": rel_path,
                                    "reason": "external_modification",
                                    "expectedHash": expected_hash,
                                    "actualHash": actual_hash,
                                },
                                "ts": call_ts,
                            },
                            "ok": true,
                            "out": {},
                            "ts": call_ts,
                        });
                        let cresp = kernel.protocol_commit_fast(
                            &snap.expanded_rules,
                            &snap.fast_state,
                            &sig_event,
                        )?;
                        snap.fast_state = cresp["fastState"].clone();
                        snap.state_summary = extract_str_vec(&cresp, "stateSummary");
                        snap.file_hashes.remove(&rel_path);
                        if snap.l1_pin.is_some() {
                            l1::passive(
                                kernel,
                                spec,
                                &path,
                                &snap,
                                json!({"kind":"signal","source":"world_sync",
                                "policyHash":spec.hash,"event":sig_event}),
                                "free",
                            )?;
                        }
                        let se = append_entry_fast(
                            &path,
                            snap.seq + 1,
                            &snap.last_hash,
                            json!({
                                "kind": "signal",
                                "source": "world_sync",
                                "policyHash": spec.hash,
                                "event": sig_event,
                            }),
                        )?;
                        snap.seq = se["seq"].as_u64().unwrap_or(snap.seq + 1);
                        snap.last_hash = se["hash"].as_str().unwrap_or(&snap.last_hash).to_string();
                        write_snapshot_atomic(&path, &snap)?;
                        world_sync_invalidated = Some(rel_path);
                    }
                }
            }
        }
    }

    // 2. Concurrent Reservation Check (`checkFastWithPending`): pass all active in-flight calls!
    let mut pending_calls: Vec<Value> = snap.pending.iter().map(|p| p.call.clone()).collect();
    let mut resp = kernel.protocol_eval_fast(
        &snap.expanded_rules,
        &snap.fast_state,
        &pending_calls,
        &call,
    )?;
    let mut allow = resp["allow"]
        .as_bool()
        .ok_or_else(|| format!("Lean protocolEvalFast missing allow: {resp}"))?;
    let mut violations = violations_to_vec(&resp);
    let mut state_summary = extract_str_vec(&resp, "stateSummary");
    let mut hot_approved = false;

    // 3. Blocking Interactive Hot-Approval (`wait_approval_secs`):
    // If blocked on a rule requiring `$host:approve` and wait > 0 (and NOT in observe mode!),
    // release flock and pause until either `$host:approve` arrives or timeout.
    let wait_secs = ctx.wait_approval_secs.unwrap_or(spec.wait_approval_secs);
    if !allow
        && !eff_observe
        && wait_secs > 0
        && violations_need_host_approval(&snap.expanded_rules, &violations)
    {
        let call_key = format!(
            "{}:{}:{}",
            ctx.tool_use_id.unwrap_or(""),
            call["tool"].as_str().unwrap_or(tool_name),
            call["args"]
        );
        let pend_file = pending_approval_path(&path, &call_key);
        let sess_flag = session
            .filter(|s| !s.is_empty() && *s != DEFAULT_SESSION_ID)
            .map(|s| format!(" --session {s}"))
            .unwrap_or_default();
        let notice = json!({
            "waitingSinceMs": now_ms(),
            "timeoutSecs": wait_secs,
            "session": session.unwrap_or(DEFAULT_SESSION_ID),
            "agent": ctx.agent_id,
            "toolUseId": ctx.tool_use_id,
            "call": call,
            "violations": violations_json(&violations),
            "approveCommand": format!("agents-lean signal --workspace {}{} approve", workspace.display(), sess_flag),
        });
        let _ = std::fs::write(
            &pend_file,
            serde_json::to_vec_pretty(&notice).unwrap_or_default(),
        );
        eprintln!(
            "[agents.lean] Waiting up to {wait_secs}s for live human approval of '{}'...\n  Approve in another terminal:\n    agents-lean signal --workspace {}{} approve",
            call["tool"].as_str().unwrap_or(tool_name),
            workspace.display(),
            sess_flag
        );

        let mut last_seen_seq = snap.seq;
        // Release flock so operator terminal can record `$host:approve`!
        drop(lock_opt.take());
        let deadline = Instant::now() + Duration::from_secs(wait_secs);

        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(150));
            let tail_seq = read_last_jsonl_entry(&path)
                .ok()
                .flatten()
                .and_then(|e| e["seq"].as_u64())
                .unwrap_or(last_seen_seq);
            if tail_seq > last_seen_seq {
                let (_, new_lock) = open_log_locked(workspace, session)?;
                snap = load_or_sync_snapshot(&path, spec, kernel)?;
                pending_calls = snap.pending.iter().map(|p| p.call.clone()).collect();
                call["ts"] = json!(ctx.now_ts.unwrap_or_else(now_secs));
                resp = kernel.protocol_eval_fast(
                    &snap.expanded_rules,
                    &snap.fast_state,
                    &pending_calls,
                    &call,
                )?;
                allow = resp["allow"].as_bool().unwrap_or(false);
                violations = violations_to_vec(&resp);
                state_summary = extract_str_vec(&resp, "stateSummary");
                last_seen_seq = snap.seq;
                if allow {
                    hot_approved = true;
                    lock_opt = Some(new_lock);
                    break;
                }
                drop(new_lock);
            }
        }
        let _ = std::fs::remove_file(&pend_file);
        if lock_opt.is_none() {
            let (_, new_lock) = open_log_locked(workspace, session)?;
            snap = load_or_sync_snapshot(&path, spec, kernel)?;
            pending_calls = snap.pending.iter().map(|p| p.call.clone()).collect();
            call["ts"] = json!(ctx.now_ts.unwrap_or_else(now_secs));
            resp = kernel.protocol_eval_fast(
                &snap.expanded_rules,
                &snap.fast_state,
                &pending_calls,
                &call,
            )?;
            allow = resp["allow"].as_bool().unwrap_or(false);
            violations = violations_to_vec(&resp);
            state_summary = extract_str_vec(&resp, "stateSummary");
            if allow {
                hot_approved = true;
            }
            lock_opt = Some(new_lock);
        }
    }

    if hot_approved {
        // The lock was dropped. Repeat canonicalization, outer checks, the
        // world probe and the clock check before issuing any new authority.
        drop(lock_opt);
        let fresh =
            load_spec(workspace, Some(&spec.source))?.ok_or("Missing policy after approval")?;
        if fresh.hash != spec.hash || fresh.document_sha256 != spec.document_sha256 {
            return Err("Policy changed while approval was pending".into());
        }
        let mut decision = pre_check_inner(
            kernel,
            workspace,
            spec,
            session,
            tool_name,
            input,
            CallContext {
                wait_approval_secs: Some(0),
                ..ctx
            },
            controlled,
        )?;
        decision.hot_approved = decision.allow;
        return Ok(decision);
    }
    let is_observed_pass = !allow && eff_observe;
    let mut check_obj = json!({
        "kind": "check",
        "policyHash": spec.hash,
        "toolUseId": ctx.tool_use_id,
        "channel":ctx.channel,
        "requestHash": request_hash,
        "observeMode": eff_observe,
        "call": call,
        "allow": allow,
        "violations": violations_json(&violations),
    });
    if is_observed_pass {
        check_obj["observed"] = json!(true);
    }
    if !pending_calls.is_empty() {
        check_obj["pendingCalls"] = Value::Array(pending_calls);
    }
    if let Some(aid) = ctx.agent_id.filter(|s| !s.trim().is_empty()) {
        check_obj["agent"] = json!(aid);
    }

    let issued = allow && managed;
    if allow && deferred && snap.l1_pin.is_some() {
        l1::passive(kernel, spec, &path, &snap, check_obj.clone(), "held")?;
    }
    if issued {
        l1::authorize(kernel, spec, &path, &snap, &mut check_obj)?;
        call = check_obj["call"].clone();
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, check_obj)?;
    let seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
    snap.seq = seq;
    snap.last_hash = entry["hash"]
        .as_str()
        .unwrap_or(&snap.last_hash)
        .to_string();
    snap.state_summary = state_summary.clone();
    if allow || is_observed_pass {
        snap.pending.push(PendingCheck {
            channel: ctx.channel,
            seq,
            tool_use_id: ctx.tool_use_id.map(String::from),
            request_hash,
            missing: None,
            call,
            created_ms: now_ms(),
            agent_id: ctx.agent_id.map(String::from),
            observed: is_observed_pass,
            dispatched: issued,
        });
    }
    write_snapshot_atomic(&path, &snap)?;
    drop(lock_opt);

    Ok(PreDecision {
        issued,
        chain_head: snap.last_hash.clone(),
        allow,
        hard_deny: false,
        violations,
        state_summary,
        seq,
        world_sync_invalidated,
        hot_approved,
    })
}

#[allow(dead_code, clippy::too_many_arguments)]
pub fn post_commit(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    tool_use_id: Option<&str>,
    response: Option<&Value>,
    cwd: Option<&Path>,
) -> Result<Option<CommitOutcome>, String> {
    post_commit_ex(
        workspace,
        kernel_bin,
        agents_md,
        session,
        tool_name,
        input,
        response,
        CallContext {
            channel: crate::protocol::Channel::Direct,
            tool_use_id,
            cwd,
            agent_id: None,
            wait_approval_secs: None,
            now_ts: None,
            observe_mode: false,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn post_commit_ex(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    response: Option<&Value>,
    ctx: CallContext<'_>,
) -> Result<Option<CommitOutcome>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    post_commit_with_kernel_ex(
        &mut kernel,
        workspace,
        &spec,
        session,
        tool_name,
        input,
        response,
        ctx,
    )
}

#[allow(dead_code, clippy::too_many_arguments)]
pub fn post_commit_with_kernel(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    tool_use_id: Option<&str>,
    response: Option<&Value>,
    cwd: Option<&Path>,
) -> Result<Option<CommitOutcome>, String> {
    post_commit_with_kernel_ex(
        kernel,
        workspace,
        spec,
        session,
        tool_name,
        input,
        response,
        CallContext {
            channel: crate::protocol::Channel::Direct,
            tool_use_id,
            cwd,
            agent_id: None,
            wait_approval_secs: None,
            now_ts: None,
            observe_mode: false,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn post_commit_with_kernel_ex(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    response: Option<&Value>,
    ctx: CallContext<'_>,
) -> Result<Option<CommitOutcome>, String> {
    complete_checked_call(
        kernel, workspace, spec, session, tool_name, input, response, ctx, None,
    )
}

/// Recovery is an out-of-band operator action. The sidecar, hooks and MCP tools
/// cannot request it. Reuse the original channel and every normal validation.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpRecovery {
    check_seq: u64,
    tool_use_id: String,
    agent: Option<String>,
    tool: String,
    arguments: Value,
    response: Value,
}

pub fn reconcile_mcp(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: &str,
    recovery: McpRecovery,
) -> Result<CommitOutcome, String> {
    if session.trim().is_empty()
        || recovery.check_seq == 0
        || recovery.tool_use_id.is_empty()
        || !recovery.arguments.is_object()
        || !recovery.response.is_object()
        || crate::daemon::is_simulation()
    {
        return Err(
            "Supply a concrete MCP check and the original arguments and result objects".into(),
        );
    }
    let spec = load_spec(workspace, agents_md)?.ok_or("Missing policy")?;
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let ctx = CallContext {
        channel: Channel::Mcp,
        tool_use_id: Some(&recovery.tool_use_id),
        agent_id: recovery.agent.as_deref(),
        ..Default::default()
    };
    complete_checked_call(
        &mut kernel,
        workspace,
        &spec,
        Some(session),
        &recovery.tool,
        &recovery.arguments,
        Some(&recovery.response),
        ctx,
        Some(recovery.check_seq),
    )?
    .ok_or_else(|| "No matching MCP reservation".into())
}

#[allow(clippy::too_many_arguments)]
fn complete_checked_call(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    response: Option<&Value>,
    ctx: CallContext<'_>,
    recovery: Option<u64>,
) -> Result<Option<CommitOutcome>, String> {
    let (path, _lock) = open_log_locked(workspace, session)?;
    if recovery.is_some() {
        if load_signing_key(None)?.is_none() {
            return Err("Operator recovery requires the original session signing key".into());
        }
        let entries = read_all_entries(&path)?;
        verify_chain(&path, &entries)?;
        validate_runtime(&entries, &kernel.engine)?;
        if entries
            .iter()
            .rev()
            .find(|e| e["kind"] == "policy")
            .is_none_or(|e| {
                e["policyHash"] != spec.hash || e["simulation"] == true || e["observeMode"] == true
            })
        {
            return Err("Recovery requires the active signed enforcement policy".into());
        }
    }
    let mut snap = load_or_sync_snapshot(&path, spec, kernel)?;

    let call = build_canonical_call(
        tool_name,
        input,
        ctx.cwd.unwrap_or(workspace),
        workspace,
        &spec.adapter,
    );
    let norm_tool = call["tool"].as_str().unwrap_or(tool_name);
    if is_forged_host_tool(tool_name, norm_tool) {
        return Err(format!(
            "forged reserved '$host:' tool name '{tool_name}' -> '{norm_tool}' rejected in post_commit (fail-closed)"
        ));
    }

    // Match the exact raw request including non-scalar fields. Do not compare
    // host-derived file_exists, which can legitimately change during a Write.
    let request_hash = request_digest(tool_name, input);
    let pos = snap
        .pending
        .iter()
        .position(|p| {
            p.tool_use_id.as_deref() == ctx.tool_use_id
                && p.agent_id.as_deref() == ctx.agent_id
                && p.channel == ctx.channel
                && recovery.is_none_or(|seq| p.seq == seq && !p.observed)
                && p.call["tool"] == call["tool"]
                && p.request_hash == request_hash
        })
        .ok_or("No pending check matches this call ID, agent, tool and arguments")?;
    let matched = snap.pending[pos].clone();
    if snap.l1_pin.is_some() && !matched.dispatched {
        return Err("A deferred L1 reservation has no dispatch to settle".into());
    }
    let checked_call = matched.call.clone();
    let ev_ts = ctx.now_ts.unwrap_or_else(now_secs);
    let tool = checked_call["tool"].as_str().unwrap_or("").to_string();
    let patch_result = if ctx.channel == Channel::Patch {
        Some(crate::patch::verify(
            &checked_call["patchPlan"],
            response,
            ctx.cwd.unwrap_or(workspace),
            workspace,
        ))
    } else {
        None
    };
    let response = match &patch_result {
        Some(Ok(verified)) => Some(verified),
        Some(Err(_)) => None,
        None => response,
    };
    let mut out =
        extract_tool_outputs_with_args(&tool, checked_call.get("args"), response, &spec.adapter);
    // A successful range/filter may have produced no text at all. Preserve
    // its actual outcome without authorizing edits or refreshing a stale read.
    if tool == "Read"
        && matches!(ctx.channel, Channel::Exec | Channel::Hook)
        && out.get("outputBytes").is_some_and(|v| v == 0)
        && checked_call["args"]["path"].as_str().is_none_or(|p| {
            !workspace
                .join(p)
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() == 0)
        })
    {
        out.insert("metadata_only".to_owned(), json!(true));
    }
    let page_update = snap
        .browser
        .prepare(kernel, &checked_call, ctx.channel, response, &mut out);
    let receipt = match contracts::receipt(spec, &tool, &checked_call["args"], response, &out) {
        _ if matches!(&patch_result, Some(Err(_))) => contracts::Receipt::Missing(
            patch_result
                .as_ref()
                .and_then(|r| r.as_ref().err())
                .cloned()
                .unwrap_or_default(),
        ),
        contracts::Receipt::Failure => contracts::Receipt::Failure,
        other => match &page_update {
            Err(why) => contracts::Receipt::Missing(why.clone()),
            Ok(_) => other,
        },
    };
    let receipt = if matches!(receipt, contracts::Receipt::Success) {
        if let Some(d) = declaration_for(&spec.raw_rules, &tool) {
            let e = json!({"call":checked_call, "ok":true, "out":out, "ts":ev_ts});
            if kernel.contract_valid(d, &checked_call, Some(&e))? {
                receipt
            } else {
                contracts::Receipt::Missing("declared output types or success_when".into())
            }
        } else {
            receipt
        }
    } else {
        receipt
    };
    let ok = match receipt {
        contracts::Receipt::Success => true,
        contracts::Receipt::Failure => {
            out.clear();
            false
        }
        contracts::Receipt::Missing(field) => {
            if matched.dispatched {
                l1::settle(kernel, spec, &path, &snap, &matched, None)?;
            }
            let entry = append_entry_fast(
                &path,
                snap.seq + 1,
                &snap.last_hash,
                json!({
                    "kind":"inconclusive","checkSeq":matched.seq,"toolUseId":ctx.tool_use_id,
                    "requestHash":request_hash,"missing":field,"agent":ctx.agent_id
                }),
            )?;
            snap.seq += 1;
            snap.last_hash = entry["hash"].as_str().unwrap().to_string();
            snap.pending[pos].missing = Some(field.clone());
            write_snapshot_atomic(&path, &snap)?;
            return Err(format!(
                "Missing or ambiguous '{field}' for {tool} at check #{}. Reservation retained until reconciled.",
                matched.seq
            ));
        }
    };
    snap.pending.remove(pos);
    let event = json!({
        "call": checked_call,
        "ok": ok,
        "out": Value::Object(out),
        "ts": ev_ts,
    });

    // World-Sync: record/update on-disk SHA-256 fingerprint after successful Read or own Edit/Write.
    let mut recorded_file_hash: Option<String> = None;
    if ok {
        if let Some(rel_path) = checked_call["args"]["path"].as_str() {
            let should_track = (tool == "Read"
                && checked_call["args"]["metadata_only"] != true
                && event["out"]["metadata_only"] != true)
                || (matches!(tool.as_str(), "Edit" | "MultiEdit" | "Write")
                    && snap.file_hashes.contains_key(rel_path));
            if should_track {
                if let Some(fp) = workspace_file_fingerprint(workspace, rel_path) {
                    if fp != "DELETED" {
                        snap.file_hashes.insert(rel_path.to_string(), fp.clone());
                        recorded_file_hash = Some(fp);
                    }
                }
            }
        }
    }

    if ctx.channel == Channel::Hook
        && ok
        && response.is_some_and(|r| r["verifiedBy"] == "codex-inspection")
        && (recorded_file_hash.is_none()
            || response.and_then(|r| r["source"].as_str()) != recorded_file_hash.as_deref())
    {
        return Err("File changed before committing an inspection range".into());
    }
    let cresp = kernel.protocol_commit_fast(&snap.expanded_rules, &snap.fast_state, &event)?;
    snap.fast_state = cresp["fastState"].clone();
    snap.state_summary = extract_str_vec(&cresp, "stateSummary");

    let mut commit_obj = json!({
        "kind": "commit",
        "checkSeq": matched.seq,
        "requestHash": request_hash,
        "contractVersion": spec.contracts.get(&tool).map(|c|&c.version),
        "toolUseId": ctx.tool_use_id,
        "event": event,
    });
    if ctx.channel == Channel::Hook && checked_call["args"].get("codexCommandHash").is_some() {
        let r = response.ok_or("Missing Codex command event")?;
        if r["commandSha256"] != checked_call["args"]["codexCommandHash"]
            || r["verifiedBy"] != "codex-exec"
            || !r["codexItem"].is_string()
            || !r["outputBytes"].is_u64()
            || r["exit_code"].as_i64().is_none()
        {
            return Err("Invalid supervised command receipt".into());
        }
        commit_obj["codexExec"] = r.clone();
    }
    commit_obj["channel"] = json!(ctx.channel);
    if recovery.is_some() {
        commit_obj["reconciledBy"] = json!("host");
    }
    if ok {
        if let Some((updated, obs)) = page_update? {
            snap.browser = updated;
            commit_obj["pageObservation"] = json!(obs);
        }
    }
    if matched.observed {
        commit_obj["observed"] = json!(true);
    }
    if let Some(aid) = ctx
        .agent_id
        .filter(|s| !s.trim().is_empty())
        .or(matched.agent_id.as_deref())
    {
        commit_obj["agent"] = json!(aid);
    }
    if let Some(ref fh) = recorded_file_hash {
        commit_obj["fileSha256"] = json!(fh);
    }

    if matched.dispatched {
        l1::settle(kernel, spec, &path, &snap, &matched, Some(&event))?;
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, commit_obj)?;
    let seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
    snap.seq = seq;
    snap.last_hash = entry["hash"]
        .as_str()
        .unwrap_or(&snap.last_hash)
        .to_string();
    write_snapshot_atomic(&path, &snap)?;

    let anchor = if spec.context_anchor {
        format_context_anchor(&snap.state_summary)
    } else {
        None
    };

    Ok(Some(CommitOutcome {
        seq,
        ok,
        state_summary: snap.state_summary,
        context_anchor: anchor,
    }))
}

/// Explicitly release an in-flight concurrent reservation (e.g. when a tool call was aborted
/// or threw before completing), freeing reserved quota / `consume_once` tokens cleanly.
pub fn release_pending_with_kernel(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
    tool_use_id: &str,
    agent_id: Option<&str>,
    caller: Channel,
) -> Result<bool, String> {
    let (path, _lock) = open_log_locked(workspace, session)?;
    let mut snap = load_or_sync_snapshot(&path, spec, kernel)?;
    let Some(pos) = snap.pending.iter().rposition(|p| {
        p.tool_use_id.as_deref() == Some(tool_use_id) && p.agent_id.as_deref() == agent_id
    }) else {
        return Ok(false);
    };
    let channel = snap.pending[pos].channel;
    if channel != caller && !(caller == Channel::Hook && channel == Channel::Patch) {
        return Err("Cannot release a reservation from another adapter".into());
    }
    if snap.pending[pos].missing.is_some() {
        return Err(
            "Cannot cancel an executed action with an inconclusive receipt. Reconcile its result."
                .into(),
        );
    }
    if snap.pending[pos].dispatched {
        return Err(
            "Cannot release a dispatched L1 action. Reconcile its original receipt.".into(),
        );
    }
    let removed = snap.pending.remove(pos);
    let mut rel_obj = json!({
        "kind": "release", "channel": channel,
        "checkSeq": removed.seq,
        "reason": if caller == Channel::Hook && tool_use_id.starts_with("codex-envelope:") {"nested patch handoff"} else {"cancelled before dispatch"},
        "requestHash": removed.request_hash,
        "toolUseId": tool_use_id,
    });
    if let Some(aid) = agent_id
        .filter(|s| !s.trim().is_empty())
        .or(removed.agent_id.as_deref())
    {
        rel_obj["agent"] = json!(aid);
    }
    if snap.l1_pin.is_some() {
        l1::passive(kernel, spec, &path, &snap, rel_obj.clone(), "free")?;
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, rel_obj)?;
    snap.seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
    snap.last_hash = entry["hash"]
        .as_str()
        .unwrap_or(&snap.last_hash)
        .to_string();
    write_snapshot_atomic(&path, &snap)?;
    Ok(true)
}

/// One-shot helper to release an in-flight pending reservation cleanly when a multi-operation
/// hook (e.g. Codex multi-file `apply_patch`) is denied on a later file.
pub fn release_pending(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_use_id: &str,
    agent_id: Option<&str>,
) -> Result<bool, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(false);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    release_pending_with_kernel(
        &mut kernel,
        workspace,
        &spec,
        session,
        tool_use_id,
        agent_id,
        Channel::Hook,
    )
}

/// Record a trusted out-of-band host signal (e.g. `test_pass`, `phase`, `approve`, `declassify`,
/// `reset_loop`, `milestone`) as `$host:<signal>` in the unified protocol log and advance `FastState`.
pub fn record_host_signal(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    signal_name: &str,
    args: Value,
) -> Result<Option<CommitOutcome>, String> {
    record_host_signal_ex(
        workspace,
        kernel_bin,
        agents_md,
        session,
        signal_name,
        args,
        None,
    )
}

/// Records an out-of-band host-observed tool completion (e.g. Cursor's `afterFileEdit`, where
/// the host IDE emits a post-edit hook without a preceding `beforeFileEdit`) directly into the
/// hash-chained protocol log and Lean 4 `FastState` so obligations (`coding/test-before-stop`),
/// test invalidation (`coding/test-before-push`), and World-Sync stay 100% accurate and replayable.
#[allow(clippy::too_many_arguments)]
pub fn record_observed_tool_event(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    tool_name: &str,
    input: &Value,
    cwd: Option<&Path>,
    agent_id: Option<&str>,
) -> Result<Option<CommitOutcome>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (path, _lock) = open_log_locked(workspace, session)?;
    let mut snap = load_or_sync_snapshot(&path, &spec, &mut kernel)?;
    if snap.l1_pin.is_some() {
        return Err("Unpaired external facts are not admitted by a pinned L1 session".into());
    }
    if l1::busy(&snap, false) {
        return Err("Cannot record facts during an unresolved L1 dispatch".into());
    }

    let ts = now_secs();
    let mut call = build_canonical_call(
        tool_name,
        input,
        cwd.unwrap_or(workspace),
        workspace,
        &spec.adapter,
    );
    call["ts"] = json!(ts);
    let event = json!({
        "call": call,
        "ok": true,
        "out": {},
        "ts": ts,
    });
    let cresp = kernel.protocol_commit_fast(&snap.expanded_rules, &snap.fast_state, &event)?;
    snap.fast_state = cresp["fastState"].clone();
    snap.state_summary = extract_str_vec(&cresp, "stateSummary");

    let mut file_sha: Option<String> = None;
    if let Some(rel_path) = event["call"]["args"]["path"].as_str() {
        if let Some(h) = workspace_file_fingerprint(workspace, rel_path) {
            snap.file_hashes.insert(rel_path.to_string(), h.clone());
            file_sha = Some(h);
        }
    }

    let mut sig_obj = json!({
        "kind": "signal",
        "source": "host_hook",
        "event": event,
    });
    if let Some(h) = file_sha {
        sig_obj["fileSha256"] = json!(h);
    }
    if let Some(aid) = agent_id.filter(|s| !s.trim().is_empty()) {
        sig_obj["agent"] = json!(aid);
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, sig_obj)?;
    let seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
    snap.seq = seq;
    snap.last_hash = entry["hash"]
        .as_str()
        .unwrap_or(&snap.last_hash)
        .to_string();
    write_snapshot_atomic(&path, &snap)?;

    let anchor = if spec.context_anchor {
        format_context_anchor(&snap.state_summary)
    } else {
        None
    };
    Ok(Some(CommitOutcome {
        seq,
        ok: true,
        state_summary: snap.state_summary,
        context_anchor: anchor,
    }))
}

fn check_test_receipt(last: &Value, command: &str) -> Result<(), String> {
    let out = &last["event"]["out"];
    if last["kind"] != "commit"
        || last["event"]["call"]["tool"] != "Bash"
        || last["event"]["ok"] != true
        || last["event"]["call"]["args"]["command"] != command
        || last["observed"] == true
    {
        return Err("Session changed during tests. Verified test requires an uninterrupted matching Bash pre-check and successful commit".into());
    }
    if let Some(runner) = crate::test_evidence::Runner::command(command) {
        let controlled = last["channel"] == "exec" || last.get("codexExec").is_some();
        let count = out["executedTests"].as_u64();
        // Native execution and the Codex supervisor see the real process
        // stream. A raw hook can sometimes only attest to the exit status.
        let empty = if controlled || count.is_some() {
            count.unwrap_or_default() == 0
        } else {
            ["stdout", "stderr", "aggregated_output"]
                .iter()
                .filter_map(|k| out[*k].as_str())
                .any(|s| {
                    (s.contains("Ran ") || s.contains("test result: ok.")) && runner.count(s) == 0
                })
        };
        if empty {
            return Err("No executed tests confirmed. Empty, fully skipped or missing test summaries do not earn test_pass.".into());
        }
    }
    Ok(())
}

pub fn record_host_signal_ex(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    signal_name: &str,
    args: Value,
    agent_id: Option<&str>,
) -> Result<Option<CommitOutcome>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (path, _lock) = open_log_locked(workspace, session)?;
    let mut snap = load_or_sync_snapshot(&path, &spec, &mut kernel)?;
    if l1::busy(&snap, false) {
        return Err("Cannot record facts during an unresolved L1 dispatch".into());
    }

    if signal_name == "test_pass" && !crate::daemon::is_simulation() {
        let command = args["command"]
            .as_str()
            .ok_or("Verified command required")?;
        let verified = if matches!(args["source"].as_str(), Some("run-test" | "exec")) {
            let argv: Vec<String> = serde_json::from_value(args["argv"].clone())
                .map_err(|_| "Missing test arguments")?;
            verified_argv(&spec, &argv) && command == crate::hook::argv_label(&argv)
        } else {
            match_verified_protocol_test_command(&spec, command, workspace).is_some()
        };
        if !snap.pending.is_empty() || !verified {
            return Err("Cannot attest an unrecognized test or concurrent operation".into());
        }
        {
            let last = read_last_jsonl_entry(&path)?.ok_or("Missing test receipt")?;
            check_test_receipt(&last, command)?;
            if (matches!(args["source"].as_str(), Some("exec" | "run-test"))
                && last["event"]["call"]["args"]["argvJson"].as_str()
                    != Some(args["argv"].to_string().as_str()))
                || last["observed"] == true
                || last["checkSeq"].as_u64().and_then(|v| v.checked_add(1)) != Some(snap.seq)
            {
                return Err("Session changed during tests. Verified test requires an uninterrupted matching Bash pre-check and successful commit".into());
            }
        }
    }
    let tool_name = if signal_name.starts_with("$host:") {
        signal_name.to_string()
    } else {
        format!("$host:{signal_name}")
    };
    let mut flat_args = Map::new();
    crate::adapters::flatten_scalars(&args, "", 0, &mut flat_args);
    let sig_ts = now_secs();
    let event = json!({
        "call": {"tool": tool_name, "args": Value::Object(flat_args), "ts": sig_ts},
        "ok": true,
        "out": {},
        "ts": sig_ts,
    });

    let cresp = kernel.protocol_commit_fast(&snap.expanded_rules, &snap.fast_state, &event)?;
    snap.fast_state = cresp["fastState"].clone();
    snap.state_summary = extract_str_vec(&cresp, "stateSummary");
    if tool_name == "$host:file_changed" {
        if let Some(p) = event["call"]["args"]["path"].as_str() {
            snap.file_hashes.remove(p);
        }
    }

    let mut sig_obj = json!({
        "kind": "signal",
        "policyHash": spec.hash,
        "event": event,
    });
    if let Some(aid) = agent_id.filter(|s| !s.trim().is_empty()) {
        sig_obj["agent"] = json!(aid);
    }

    if snap.l1_pin.is_some() {
        l1::passive(&mut kernel, &spec, &path, &snap, sig_obj.clone(), "free")?;
    }
    let entry = append_entry_fast(&path, snap.seq + 1, &snap.last_hash, sig_obj)?;
    let seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
    snap.seq = seq;
    snap.last_hash = entry["hash"]
        .as_str()
        .unwrap_or(&snap.last_hash)
        .to_string();
    write_snapshot_atomic(&path, &snap)?;

    let anchor = if spec.context_anchor {
        format_context_anchor(&snap.state_summary)
    } else {
        None
    };
    Ok(Some(CommitOutcome {
        seq,
        ok: true,
        state_summary: snap.state_summary,
        context_anchor: anchor,
    }))
}

/// Spawn a child protocol session inheriting parent's committed events/restrictions cleanly.
/// Ensures subagents NEVER silently drop parent's `forbidAfter` / `workflow` / `limit` state!
pub fn spawn_subsession(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    parent_session: &str,
    child_session: &str,
) -> Result<Value, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Err("no ```agent-protocol block found in AGENTS.md".to_string());
    };
    if child_session.trim().is_empty() || child_session == parent_session {
        return Err("invalid child session id".to_string());
    }

    let (parent_path, parent_lock) = open_log_locked(workspace, Some(parent_session))?;
    let parent_entries = read_all_entries(&parent_path)?;
    verify_chain(&parent_path, &parent_entries)?;
    if parent_entries.is_empty() {
        return Err("Unknown parent session".into());
    }
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    validate_runtime(&parent_entries, &kernel.engine)?;
    let parent = load_or_sync_snapshot(&parent_path, &spec, &mut kernel)?;
    if parent.l1_pin.is_some() {
        return Err("Pinned L1 sessions do not import or fork evidence".into());
    }
    if !parent.pending.is_empty() || parent.browser.has_owned_tabs() {
        return Err("Resolve pending calls and close owned tabs before forking a session".into());
    }
    drop(parent_lock);

    let (child_path, _lock) = open_log_locked(workspace, Some(child_session))?;
    if child_path.exists() && !read_all_entries(&child_path)?.is_empty() {
        return Err(format!(
            "child protocol session '{child_session}' already has entries"
        ));
    }

    let mut snap = load_or_sync_snapshot(&child_path, &spec, &mut kernel)?;
    if snap.l1_pin.is_some() {
        return Err("A pinned L1 session cannot inherit evidence".into());
    }

    let mut inherited = 0usize;
    for e in &parent_entries {
        if e["kind"] == "commit" || e["kind"] == "signal" {
            let ev = &e["event"];
            let p_seq = e["seq"].as_u64().unwrap_or(0);
            let p_hash = e["hash"].as_str().unwrap_or("");
            let cresp = kernel.protocol_commit_fast(&snap.expanded_rules, &snap.fast_state, ev)?;
            snap.fast_state = cresp["fastState"].clone();
            snap.state_summary = extract_str_vec(&cresp, "stateSummary");
            let logged = append_entry_fast(
                &child_path,
                snap.seq + 1,
                &snap.last_hash,
                json!({
                    "kind": "signal",
                    "inheritedFrom": parent_session,
                    "inheritedParentSeq": p_seq,
                    "inheritedFromHash": p_hash,
                    "policyHash": spec.hash,
                    "event": ev,
                }),
            )?;
            snap.seq = logged["seq"].as_u64().unwrap_or(snap.seq + 1);
            snap.last_hash = logged["hash"]
                .as_str()
                .unwrap_or(&snap.last_hash)
                .to_string();
            inherited += 1;
        }
    }
    write_snapshot_atomic(&child_path, &snap)?;

    Ok(json!({
        "ok": true,
        "parentSession": parent_session,
        "childSession": child_session,
        "inheritedEvents": inherited,
        "stateSummary": snap.state_summary,
    }))
}

/// Builds a compact, deterministic Lean 4 Ground-Truth Anti-Compaction Snapshot
/// for injection at `SessionStart`, `PreCompact`, `PreCompress`, or via Python/TS SDK `context_anchor()`.
/// Eliminates Turn-0 amnesia immediately after context compaction!
pub fn build_session_anchor_snapshot(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
    trigger_source: &str,
) -> Result<Option<String>, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(None);
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (path, _lock) = open_log_locked(workspace, session)?;
    let snap = load_or_sync_snapshot(&path, &spec, &mut kernel)?;
    // Loading the session still binds its exact policy. Returning no
    // text disables automatic host injection, including the first turn.
    Ok(spec
        .context_anchor
        .then(|| format_session_anchor_from_snap(&snap, &spec, trigger_source)))
}

fn format_session_anchor_from_snap(
    snap: &ProtocolSnapshot,
    spec: &ProtocolSpec,
    trigger_source: &str,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "[agents.lean Ground-Truth Memory Anchor ({trigger_source}) | rules={} | seq=#{} | policy={}]",
        snap.expanded_rules.len(),
        snap.seq,
        &spec.hash[..12.min(spec.hash.len())]
    ));
    if snap.state_summary.is_empty() {
        lines.push(
            "  - All Lean 4 formal protocol rules are active; zero prior events recorded yet."
                .to_string(),
        );
    } else {
        for s in &snap.state_summary {
            lines.push(format!("  - {s}"));
        }
    }
    if !snap.file_hashes.is_empty() {
        let mut files: Vec<&str> = snap.file_hashes.keys().map(String::as_str).collect();
        files.sort_unstable();
        let preview = if files.len() > 12 {
            format!("{} (+{} more)", files[..12].join(", "), files.len() - 12)
        } else {
            files.join(", ")
        };
        lines.push(format!(
            "  - World-Sync tracked files ({}): {preview}",
            files.len()
        ));
    }
    if !snap.pending.is_empty() {
        lines.push(format!(
            "  - In-flight reserved checks: {}",
            snap.pending.len()
        ));
    }
    lines.push(
        "  (Authoritative Lean 4 FastState — trust this snapshot over compressed chat summaries.)"
            .to_string(),
    );
    lines.join("\n")
}

/// Expose only correlation fields to status consumers. Original arguments stay in the host log.
fn pending_details(snap: &ProtocolSnapshot) -> Vec<Value> {
    snap.pending
        .iter()
        .map(|p| {
            json!({
                "checkSeq":p.seq, "tool":p.call["tool"], "toolUseId":p.tool_use_id,
                "agent":p.agent_id, "missing":p.missing, "startedMs":p.created_ms,
            })
        })
        .collect()
}

/// Inspect live O(1) protocol state & anti-compaction working-memory summary for a session.
pub fn status_summary(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
) -> Result<Value, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(
            json!({"ok": true, "active": false, "message": "No ```agent-protocol block in AGENTS.md"}),
        );
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (path, _lock) = open_log_locked(workspace, session)?;
    let snap = load_or_sync_snapshot(&path, &spec, &mut kernel)?;
    Ok(json!({
        "ok": true,
        "active": true,
        "mode": if spec.observe_mode { "observe" } else { "enforce" },
        "source": spec.source.display().to_string(),
        "policyHash": spec.hash,
        "ruleCount": snap.expanded_rules.len(),
        "log": path.display().to_string(),
        "seq": snap.seq,
        "lastHash": snap.last_hash,
        "pendingChecks": snap.pending.len(),
        "runtime": snap.runtime,
        "pending": pending_details(&snap),
        "trackedFiles": snap.file_hashes.keys().cloned().collect::<Vec<_>>(),
        "stateSummary": snap.state_summary,
        "contextAnchor": format_context_anchor(&snap.state_summary),
    }))
}

/// Structured per-rule live checklist for Virtual MCP Introspection (`guard_checklist` / `guard_status`).
/// Gives LLMs a read-only window into their exact Lean 4 `FastState` so they plan instead of guessing.
pub fn checklist_summary(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
) -> Result<Value, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Ok(json!({"ok": true, "active": false, "rules": []}));
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let (path, _lock) = open_log_locked(workspace, session)?;
    let snap = load_or_sync_snapshot(&path, &spec, &mut kernel)?;
    let states = snap.fast_state.as_array().cloned().unwrap_or_default();
    let mut items = Vec::new();
    for (idx, rule) in snap.expanded_rules.iter().enumerate() {
        let st = states.get(idx).cloned().unwrap_or(Value::Null);
        let sum = snap.state_summary.get(idx).cloned().unwrap_or_default();
        items.push(json!({
            "id": rule["id"],
            "kind": rule["kind"],
            "message": rule["message"],
            "state": st,
            "summary": sum,
        }));
    }
    Ok(json!({
        "ok": true,
        "active": true,
        "seq": snap.seq,
        "policyHash": spec.hash,
        "pendingChecks": snap.pending.len(),
        "runtime": snap.runtime,
        "pending": pending_details(&snap),
        "trackedFiles": snap.file_hashes.keys().cloned().collect::<Vec<_>>(),
        "rules": items,
        "contextAnchor": format_context_anchor(&snap.state_summary),
    }))
}

/// Static Lean 4 policy audit (`protocolAudit`).
pub fn audit_spec(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
) -> Result<Value, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Err("no ```agent-protocol block found in AGENTS.md".to_string());
    };
    audit_compiled(kernel_bin, &spec)
}

pub(crate) fn review_candidate(
    ws: &Path,
    kernel: &Path,
    template: Option<&str>,
) -> Result<ProtocolSpec, String> {
    let spec = match template {
        Some(text) => compile_protocol_md(text, ws, &ws.join("AGENT-PROTOCOL.md"))?,
        None => candidate_spec(ws, None)?,
    }
    .ok_or("Missing project policy")?;
    check_audit(audit_compiled(kernel, &spec)?)?;
    Ok(spec)
}

fn audit_compiled(kernel_bin: &Path, spec: &ProtocolSpec) -> Result<Value, String> {
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let mut resp = kernel.protocol_audit(&spec.presets, &spec.raw_rules)?;
    if resp["ok"] == true
        && let Some(pin) = l1::profile(spec, None, true)?
    {
        let init = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules)?;
        l1::install(
            &mut kernel,
            spec,
            &pin,
            init["rules"].as_array().ok_or("Missing L1 expansion")?,
            &init["fastState"],
        )?;
        resp["l1Pin"] = json!(pin);
    }
    if let Some(o) = resp.as_object_mut() {
        o.insert("manifest".into(), spec.manifest());
        o.insert("documentSha256".into(), json!(spec.document_sha256));
        o.insert("policyHash".into(), json!(spec.hash));
        o.insert("runtime".into(), json!(kernel.engine));
        o.insert("source".into(), json!(spec.source.display().to_string()));
        o.insert("contextAnchor".into(), json!(spec.context_anchor));
        o.insert("extractors".into(), json!(spec.adapter.extractors.len()));
        o.insert("contracts".into(), json!(spec.contracts));
        o.insert(
            "clauses".into(),
            json!(
                spec.raw_rules
                    .iter()
                    .filter(|r| r["kind"] == "clause")
                    .collect::<Vec<_>>()
            ),
        );
        o.insert(
            "metas".into(),
            json!(
                spec.raw_rules
                    .iter()
                    .filter(|r| r["kind"] == "meta")
                    .collect::<Vec<_>>()
            ),
        );
        o.insert("observeMode".into(), json!(spec.observe_mode));
    }
    Ok(resp)
}

pub fn require_audit(
    workspace: &Path,
    kernel: &Path,
    agents_md: Option<&Path>,
) -> Result<Value, String> {
    check_audit(audit_spec(workspace, kernel, agents_md)?)
}

fn check_audit(result: Value) -> Result<Value, String> {
    if result["ok"] != true || result["rules"].as_array().is_none_or(Vec::is_empty) {
        return Err(format!(
            "Policy activation denied: {} {}",
            result["error"], result["findings"]
        ));
    }
    Ok(result)
}

/// Long-lived NDJSON stdio protocol sidecar server (`agent-guard-proxy protocol-serve`)
/// keeping a warm Lean 4 kernel so custom Python/TypeScript/Go WorkAgents get sub-ms checks.
///
/// Requests (one JSON object per line on stdin):
/// - `{"cmd":"preCheck","session":"s1","tool":"navigate_page","args":{"pageId":7},"toolUseId":"t1"}`
/// - `{"cmd":"postCommit","session":"s1","tool":"new_page","args":{},"toolUseId":"t1","response":{...}}`
/// - `{"cmd":"stopGate","session":"s1"}`
/// - `{"cmd":"status","session":"s1"}`
pub fn run_protocol_serve(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
) -> Result<(), String> {
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match crate::strict_json::parse(trimmed) {
            Err(e) => json!({"ok": false, "error": format!("invalid JSON: {e}")}),
            Ok(req) => handle_serve_request(&mut kernel, workspace, agents_md, &req),
        };
        writeln!(out, "{resp}").map_err(|e| format!("stdout write error: {e}"))?;
        out.flush()
            .map_err(|e| format!("stdout flush error: {e}"))?;
    }
    Ok(())
}

/// Obtain an inert JSON value without creating a session or exposing the
/// command transport to an extension.
pub fn l1_snapshot(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session: Option<&str>,
) -> Result<Value, String> {
    let spec = load_spec(workspace, agents_md)?.ok_or("Missing L1 policy")?;
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let resolved = resolve_session(workspace, session)?;
    l1::inspect(&mut kernel, workspace, &spec, resolved.as_deref())
}

fn handle_serve_request(
    kernel: &mut KernelClient,
    workspace: &Path,
    agents_md: Option<&Path>,
    req: &Value,
) -> Value {
    let cmd = req["cmd"].as_str().unwrap_or("");
    if !crate::daemon::is_simulation() && (cmd == "hostSignal" || req.get("ts").is_some()) {
        return json!({"ok":false,"error":"Host signals and clock overrides are unavailable on the execution channel. Use the trusted operator CLI."});
    }
    if matches!(cmd, "dispatch" | "postCommit" | "l1Snapshot")
        && ["session", "agent", "toolUseId"]
            .iter()
            .any(|k| !req[*k].is_null() && req[*k].as_str().is_none_or(|v| v.trim().is_empty()))
    {
        return json!({"ok":false,"error":"Invalid request identity"});
    }
    if cmd == "dispatch"
        && (!req["args"].is_object()
            || req["tool"].as_str().is_none_or(|s| s.trim().is_empty())
            || req["toolUseId"].as_str().is_none()
            || req.get("waitApprovalSecs").is_some_and(|s| !s.is_u64())
            || req.as_object().is_none_or(|o| {
                o.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "cmd"
                            | "tool"
                            | "args"
                            | "toolUseId"
                            | "session"
                            | "agent"
                            | "waitApprovalSecs"
                    )
                })
            }))
    {
        return json!({"ok":false,"error":"Dispatch requires a tool, arguments and a fresh identifier. Host state is not accepted."});
    }
    let resolved = match resolve_session(workspace, req["session"].as_str()) {
        Ok(s) => s,
        Err(e) => return json!({"ok":false,"error":e}),
    };
    let session = resolved.as_deref();
    let spec = match load_spec(workspace, agents_md) {
        Ok(Some(s)) => s,
        Ok(None) => return json!({"ok": false, "error": "no ```agent-protocol block in AGENTS.md"}),
        Err(e) => return json!({"ok": false, "error": e}),
    };
    match cmd {
        "l1Snapshot" => {
            if req
                .as_object()
                .is_none_or(|o| o.keys().any(|k| k != "cmd" && k != "session"))
            {
                return json!({"ok":false,"error":"l1Snapshot accepts only a session selector"});
            }
            l1::inspect(kernel, workspace, &spec, session)
                .unwrap_or_else(|e| json!({"ok":false,"error":e}))
        }
        "dispatch" if spec.observe_mode || crate::daemon::is_simulation() => {
            json!({"ok":false,"error":"Live dispatch requires enforcement mode"})
        }
        "preCheck" | "dispatch" => {
            let tool = req["tool"].as_str().unwrap_or("");
            let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
            let tid = req["toolUseId"].as_str();
            let agent_id = req["agent"].as_str();
            let wait_secs = req["waitApprovalSecs"].as_u64();
            let now_ts = req["ts"].as_u64();
            match pre_check_inner(
                kernel,
                workspace,
                &spec,
                session,
                tool,
                &args,
                CallContext {
                    channel: crate::protocol::Channel::Sdk,
                    tool_use_id: tid,
                    cwd: None,
                    agent_id,
                    wait_approval_secs: wait_secs,
                    now_ts,
                    observe_mode: spec.observe_mode,
                },
                cmd == "dispatch",
            ) {
                Ok(d) => json!({
                    "ok": true,
                    "issued":d.issued,
                    "allow": d.allow,
                    "hardDeny": d.hard_deny,
                    "seq": d.seq,
                    "chainHead": d.chain_head,
                    "violations": violations_json(&d.violations),
                    "stateSummary": d.state_summary,
                    "worldSyncInvalidated": d.world_sync_invalidated,
                    "hotApproved": d.hot_approved,
                }),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "postCommit" => {
            let tool = req["tool"].as_str().unwrap_or("");
            let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
            let tid = req["toolUseId"].as_str();
            let agent_id = req["agent"].as_str();
            let now_ts = req["ts"].as_u64();
            let resp = req.get("response");
            match post_commit_with_kernel_ex(
                kernel,
                workspace,
                &spec,
                session,
                tool,
                &args,
                resp,
                CallContext {
                    channel: crate::protocol::Channel::Sdk,
                    tool_use_id: tid,
                    cwd: None,
                    agent_id,
                    wait_approval_secs: None,
                    now_ts,
                    observe_mode: false,
                },
            ) {
                Ok(Some(c)) => json!({
                    "ok": true,
                    "committed": true,
                    "seq": c.seq,
                    "succeeded": c.ok,
                    "stateSummary": c.state_summary,
                    "contextAnchor": c.context_anchor,
                }),
                Ok(None) => json!({"ok": true, "committed": false}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "releasePending" => {
            let tid = req["toolUseId"].as_str().unwrap_or("");
            let agent_id = req["agent"].as_str();
            if tid.is_empty() {
                return json!({"ok": false, "error": "releasePending requires non-empty toolUseId"});
            }
            match release_pending_with_kernel(
                kernel,
                workspace,
                &spec,
                session,
                tid,
                agent_id,
                Channel::Sdk,
            ) {
                Ok(released) => json!({"ok": true, "released": released}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "hostSignal" => {
            let sig = req["signal"].as_str().unwrap_or("");
            let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
            let agent_id = req["agent"].as_str();
            let sig_ts = req["ts"].as_u64().unwrap_or_else(now_secs);
            let (path, _lock) = match open_log_locked(workspace, session) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let mut snap = match load_or_sync_snapshot(&path, &spec, kernel) {
                Ok(s) => s,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let tool_name = if sig.starts_with("$host:") {
                sig.to_string()
            } else {
                format!("$host:{sig}")
            };
            let mut flat_args = Map::new();
            crate::adapters::flatten_scalars(&args, "", 0, &mut flat_args);
            let event = json!({"call": {"tool": tool_name, "args": Value::Object(flat_args), "ts": sig_ts}, "ok": true, "out": {}, "ts": sig_ts});
            match kernel.protocol_commit_fast(&snap.expanded_rules, &snap.fast_state, &event) {
                Ok(cresp) => {
                    snap.fast_state = cresp["fastState"].clone();
                    snap.state_summary = extract_str_vec(&cresp, "stateSummary");
                    let mut sig_obj =
                        json!({"kind": "signal", "policyHash": spec.hash, "event": event});
                    if let Some(aid) = agent_id.filter(|s| !s.trim().is_empty()) {
                        sig_obj["agent"] = json!(aid);
                    }
                    match append_entry_fast(&path, snap.seq + 1, &snap.last_hash, sig_obj) {
                        Ok(entry) => {
                            snap.seq = entry["seq"].as_u64().unwrap_or(snap.seq + 1);
                            snap.last_hash = entry["hash"]
                                .as_str()
                                .unwrap_or(&snap.last_hash)
                                .to_string();
                            let _ = write_snapshot_atomic(&path, &snap);
                            json!({"ok": true, "seq": snap.seq, "stateSummary": snap.state_summary})
                        }
                        Err(e) => json!({"ok": false, "error": e}),
                    }
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "status" => {
            let (path, _lock) = match open_log_locked(workspace, session) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            match load_or_sync_snapshot(&path, &spec, kernel) {
                Ok(snap) => {
                    json!({
                                    "ok": true,
                                    "seq": snap.seq,
                                    "policyHash": spec.hash,
                                    "pendingChecks": snap.pending.len(),
                                    "runtime": snap.runtime,
                    "pending": pending_details(&snap),
                                    "trackedFiles": snap.file_hashes.keys().cloned().collect::<Vec<_>>(),
                                    "stateSummary": snap.state_summary,
                                    "contextAnchor": format_context_anchor(&snap.state_summary),
                                })
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "checklist" => {
            let (path, _lock) = match open_log_locked(workspace, session) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            match load_or_sync_snapshot(&path, &spec, kernel) {
                Ok(snap) => {
                    let states = snap.fast_state.as_array().cloned().unwrap_or_default();
                    let rules_view: Vec<Value> = snap
                        .expanded_rules
                        .iter()
                        .enumerate()
                        .map(|(idx, r)| {
                            json!({
                                "id": r["id"],
                                "kind": r["kind"],
                                "message": r["message"],
                                "state": states.get(idx).cloned().unwrap_or(Value::Null),
                                "summary": snap.state_summary.get(idx).cloned().unwrap_or_default(),
                            })
                        })
                        .collect();
                    json!({
                                    "ok": true,
                                    "seq": snap.seq,
                                    "policyHash": spec.hash,
                                    "pendingChecks": snap.pending.len(),
                                    "runtime": snap.runtime,
                    "pending": pending_details(&snap),
                                    "rules": rules_view,
                                    "contextAnchor": format_context_anchor(&snap.state_summary),
                                })
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "stopGate" => {
            let agent_id = req["agent"].as_str();
            match check_stop_gate_with_kernel(kernel, workspace, &spec, session, agent_id) {
                Ok(d) => json!({
                    "ok": true,
                    "allow": d.allow,
                    "seq": d.seq,
                    "chainHead": d.chain_head,
                    "violations": violations_json(&d.violations),
                    "stateSummary": d.state_summary,
                }),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "contextAnchor" => {
            let source = req["source"].as_str().unwrap_or("sdk");
            let (path, _lock) = match open_log_locked(workspace, session) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            match load_or_sync_snapshot(&path, &spec, kernel) {
                Ok(snap) => {
                    let anchor = format_session_anchor_from_snap(&snap, &spec, source);
                    json!({
                        "ok": true,
                        "seq": snap.seq,
                        "policyHash": spec.hash,
                        "contextAnchor": anchor,
                        "stateSummary": snap.state_summary,
                    })
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        other => json!({"ok": false, "error": format!("unknown protocol-serve cmd '{other}'")}),
    }
}

// ---------------------------------------------------------------------------------------------
// Offline Full Lean 4 Replay Verification + Per-Rule Compliance Certificate
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct RuleComplianceStats {
    pub id: String,
    pub kind: String,
    pub blocks: usize,
    pub active_versions: usize,
}

#[derive(Debug, Default)]
pub struct VerifyReport {
    pub entries: usize,
    pub policies: usize,
    pub checks: usize,
    pub allowed: usize,
    pub blocked: usize,
    pub observed_would_block: usize,
    pub pending: usize,
    pub inconclusive: usize,
    pub outer_rejections: usize,
    pub observe_only: bool,
    pub simulation: bool,
    pub stop_allowed: bool,
    pub commits: usize,
    pub failed_commits: usize,
    pub releases: usize,
    pub signals: usize,
    pub blocks_per_rule: BTreeMap<String, usize>,
    pub per_rule: BTreeMap<String, RuleComplianceStats>,
    pub agents: BTreeMap<String, usize>,
    pub latest_policy_hash: String,
    pub document_sha256: String,
    /// Header and terminal markers, independently validated when L1 is required.
    pub sealed_reference: Option<String>,
    pub l1_verified: Option<String>,
    pub engine_matches: bool,
    pub timeline: Vec<String>,
    pub final_hash: String,
    signatures_expected: bool,
    /// Count only entries and host signals actually authenticated with the host key.
    pub signed_entries: usize,
    pub host_signed_signals: usize,
}

impl VerifyReport {
    fn authentication(&self) -> &'static str {
        if !self.signatures_expected {
            UNSIGNED_MODE
        } else if self.signed_entries == self.entries && self.entries > 0 {
            "verified-hmac-sha256"
        } else {
            "unverified-signatures"
        }
    }

    pub fn check_authentication(&self, replay_only: bool) -> Result<(), String> {
        if !replay_only && self.signatures_expected && self.signed_entries != self.entries {
            return Err("Signed log requires its signing key. Use --replay-only for unauthenticated inspection.".into());
        }
        Ok(())
    }

    pub fn complete(&self) -> bool {
        self.engine_matches
            && (!self.signatures_expected || self.signed_entries == self.entries)
            && self.policies == 1
            && self.stop_allowed
            && self.pending == 0
            && self.inconclusive == 0
            && !self.observe_only
            && !self.simulation
    }
    pub fn completion_summary(&self) -> String {
        format!(
            "{} (pending={}, missing_receipts={}, final_stop={}, observe={}, simulation={}, outer_rejections={}, releases={}, policies={}, authentication={}, policy_blocks={})",
            if self.complete() {
                "COMPLETE"
            } else {
                "INCOMPLETE"
            },
            self.pending,
            self.inconclusive,
            self.stop_allowed,
            self.observe_only,
            self.simulation,
            self.outer_rejections,
            self.releases,
            self.policies,
            self.authentication(),
            self.blocked
        )
    }
}

fn summarize_call(call: &Value) -> String {
    let tool = call["tool"].as_str().unwrap_or("?");
    let mut parts = Vec::new();
    if let Some(obj) = call["args"].as_object() {
        for key in [
            "path", "pageId", "draftId", "phase", "url", "uid", "amount", "reason",
        ] {
            if let Some(v) = obj.get(key) {
                let s = v
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string());
                parts.push(format!("{key}={s}"));
            }
        }
    }
    format!("{tool}({})", parts.join(", "))
}

fn agent_tag(e: &Value) -> String {
    e.get("agent")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("[{s}] "))
        .unwrap_or_default()
}

/// Offline verifier: validates SHA-256 hash chain AND replays EVERY check through Lean 4
/// `protocolCheck` (which runs `replayFast` + `checkFastWithPending`, proven equal to `allowed`
/// when `pendingCalls = []` and non-overcommitting under concurrent reservations) under the
/// exact rule version active at that sequence number!
#[cfg(test)]
pub fn verify_log(path: &Path, kernel_bin: &Path) -> Result<VerifyReport, String> {
    verify_log_with_expected_policy(path, kernel_bin, None)
}

/// Offline verifier with optional workspace `AGENTS.md` policy-hash anchoring:
/// 1. Validates SHA-256 hash chain & per-policy `rulesHash` integrity.
/// 2. Rejects any `commit` attempting to smuggle a reserved `$host:*` tool name.
/// 3. Replays EVERY check through Lean 4 `protocolCheck` under exact active rules & pending calls.
/// 4. When `expected_policy_hash` is provided, rejects logs whose final policy hash differs or is empty!
#[cfg(test)]
pub fn verify_log_with_expected_policy(
    path: &Path,
    kernel_bin: &Path,
    expected_policy_hash: Option<&str>,
) -> Result<VerifyReport, String> {
    let key = load_signing_key(None)?;
    verify_log_full(
        path,
        kernel_bin,
        expected_policy_hash,
        key.as_deref(),
        false,
    )
}

/// Full offline cryptographic + formal Lean 4 verifier:
/// 1. Validates SHA-256 hash chain & per-policy `rulesHash` integrity.
/// 2. When `signing_key` / `require_sig` is enabled, validates RFC 2104 HMAC-SHA256 `sig` on
///    every entry AND `hostSig` on every trusted operator `$host:*` signal (anti-forgery!).
/// 3. Rejects any `commit` attempting to smuggle a reserved `$host:*` or `$lifecycle:*` tool.
/// 4. Replays EVERY check through Lean 4 `protocolCheck` under exact active rules & pending calls.
/// 5. When `expected_policy_hash` is provided, rejects logs whose final policy hash differs or is empty!
pub fn verify_log_full(
    path: &Path,
    kernel_bin: &Path,
    expected_policy_hash: Option<&str>,
    signing_key: Option<&[u8]>,
    require_sig: bool,
) -> Result<VerifyReport, String> {
    replay_engine(
        path,
        kernel_bin,
        expected_policy_hash,
        signing_key,
        require_sig,
        false,
    )
}

pub fn replay_engine(
    path: &Path,
    kernel_bin: &Path,
    expected_policy_hash: Option<&str>,
    signing_key: Option<&[u8]>,
    require_sig: bool,
    compare_engine: bool,
) -> Result<VerifyReport, String> {
    if require_sig && signing_key.is_none() {
        return Err(
            "--require-sig requires a signing key via --signing-key-file, AGENT_GUARD_SIGNING_KEY_FILE, or AGENT_GUARD_SIGNING_KEY"
                .to_string(),
        );
    }
    if !path.exists() {
        return Err(format!("protocol log '{}' does not exist", path.display()));
    }
    let entries = read_all_entries(path)?;
    let final_hash = verify_chain(path, &entries)?;
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;

    let mut report = VerifyReport {
        signatures_expected: entries.first().is_some_and(|e| e["authMode"] == HMAC_MODE),
        sealed_reference: entries
            .first()
            .and_then(|e| e["l1Pin"]["reference"].as_str())
            .filter(|_| {
                entries
                    .last()
                    .is_some_and(|e| e["l1Stop"] == true && e["l1Sealed"] == true)
            })
            .map(str::to_owned),
        engine_matches: true,
        entries: entries.len(),
        final_hash,
        ..Default::default()
    };
    let mut browser = browser::Ledger::default();
    let mut active_definitions: &[Value] = &[];
    let mut strict_browser = false;
    let mut policies: HashMap<String, (Vec<Value>, bool)> = HashMap::new();
    let mut checks: HashMap<u64, (bool, bool, Value)> = HashMap::new();
    let mut resolved: HashSet<u64> = HashSet::new();
    let mut codex_items = HashSet::new();
    let mut in_flight: Vec<(u64, Value)> = Vec::new();
    let mut inconclusive = HashSet::new();
    let mut history: Vec<Value> = Vec::new();

    for e in &entries {
        let seq = e["seq"].as_u64().unwrap_or(0);
        // Verify HMAC-SHA256 entry signature when present or required
        if let Some(key) = signing_key {
            let entry_h = e["hash"].as_str().unwrap_or("");
            if let Some(sig) = e.get("sig").and_then(|v| v.as_str()) {
                let expected_sig = hmac_sha256_hex(key, entry_h.as_bytes());
                if !constant_time_eq_str(sig, &expected_sig) {
                    return Err(format!(
                        "seq={seq}: HMAC-SHA256 entry signature mismatch (log tampered or wrong signing key!)"
                    ));
                }
                report.signed_entries += 1;
            } else if require_sig {
                return Err(format!(
                    "seq={seq}: missing HMAC-SHA256 'sig' under --require-sig (fail-closed)"
                ));
            }
        }

        if let Some(aid) = e
            .get("agent")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            *report.agents.entry(aid.to_string()).or_default() += 1;
        }
        let atag = agent_tag(e);
        report.stop_allowed = e["kind"] == "check"
            && e["call"]["tool"] == "$lifecycle:stop"
            && e["allow"] == true
            && e["observed"] != true;
        report.observe_only |=
            e["observeMode"] == true || e["observed"] == true || e["source"] == "host_hook";
        if matches!(
            e["kind"].as_str(),
            Some("commit" | "release" | "inconclusive")
        ) {
            let cs = e["checkSeq"].as_u64().ok_or("missing checkSeq")?;
            let check = entries
                .get(cs.saturating_sub(1) as usize)
                .ok_or("unknown check")?;
            if !in_flight.iter().any(|(s, _)| *s == cs)
                || check["agent"] != e["agent"]
                || check["toolUseId"] != e["toolUseId"]
                || check["requestHash"] != e["requestHash"]
            {
                return Err(format!(
                    "seq={seq}: unmatched receipt or cancellation for check #{cs}"
                ));
            }
            if e["kind"] == "release" && check["channel"] != e["channel"] {
                return Err(format!("seq={seq}: cancellation from another adapter"));
            }
            if e["kind"] == "release" && inconclusive.contains(&cs) {
                return Err(format!(
                    "seq={seq}: inconclusive execution cannot be cancelled"
                ));
            }
            if e["kind"] == "commit" {
                inconclusive.remove(&cs);
            }
        }
        match e["kind"].as_str() {
            Some("policy") => {
                let recorded: crate::engine::Engine = serde_json::from_value(e["runtime"].clone())
                    .map_err(|_| format!("seq={seq}: missing execution identity"))?;
                if recorded != kernel.engine {
                    report.engine_matches = false;
                    if !compare_engine {
                        return Err(format!(
                            "seq={seq}: execution engine mismatch (recorded kernel {}, running {}). Use --replay-only --compare-engine for a diagnostic comparison.",
                            recorded.kernel_sha256, kernel.engine.kernel_sha256
                        ));
                    }
                    report.timeline.push(format!(
                        "DIAGNOSTIC ONLY: comparing with kernel {} proxy {}",
                        kernel.engine.kernel_sha256, kernel.engine.proxy_sha256
                    ));
                }
                report.timeline.push(format!(
                    "Recorded engine: kernel {} proxy {}",
                    recorded.kernel_sha256, recorded.proxy_sha256
                ));
                let rules = e["rules"].as_array().cloned().unwrap_or_default();
                report.simulation |= e["simulation"] == true;
                let definitions = e["definitions"]
                    .as_array()
                    .ok_or("missing rule definitions")?;
                let expanded =
                    kernel.protocol_init_fast(&extract_str_vec(e, "presets"), definitions)?;
                if expanded["rules"] != e["rules"] {
                    return Err(format!(
                        "seq={seq}: expanded policy differs from Lean audit"
                    ));
                }
                let claimed = e["policyHash"].as_str().unwrap_or("");
                let manifest = &e["manifest"];
                if manifest["engine"] != "agent-protocol/meta-1"
                    || manifest["contracts"] != e["contracts"]
                    || manifest["presets"] != e["presets"]
                    || manifest["rules"] != e["definitions"]
                    || manifest["observeMode"] != e["observeMode"]
                    || sha256_hex(manifest.to_string().as_bytes()) != claimed
                {
                    return Err(format!(
                        "seq={seq}: policy manifest does not match policyHash"
                    ));
                }
                if !in_flight.is_empty() {
                    return Err(format!(
                        "seq={seq}: cannot change policy while calls are pending"
                    ));
                }
                if let Some(claimed_rh) = e.get("rulesHash").and_then(|v| v.as_str()) {
                    let recomputed = sha256_hex(Value::Array(rules.clone()).to_string().as_bytes());
                    if claimed_rh != recomputed {
                        return Err(format!(
                            "seq={seq}: policy rulesHash mismatch (tampered rules array!)"
                        ));
                    }
                }
                strict_browser = extract_str_vec(e, "presets")
                    .iter()
                    .any(|p| p == "browser/strict-active-tab");
                active_definitions = e["definitions"]
                    .as_array()
                    .ok_or("Missing policy definitions")?;
                report.latest_policy_hash = claimed.to_string();
                report.document_sha256 = e["documentSha256"]
                    .as_str()
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(|| format!("seq={seq}: missing policy document fingerprint"))?
                    .to_owned();
                for r in &rules {
                    let rid = r["id"].as_str().unwrap_or("").to_string();
                    let rkind = r["kind"].as_str().unwrap_or("requireSince").to_string();
                    if !rid.is_empty() {
                        let st = report.per_rule.entry(rid.clone()).or_insert_with(|| {
                            RuleComplianceStats {
                                id: rid,
                                kind: rkind,
                                blocks: 0,
                                active_versions: 0,
                            }
                        });
                        st.active_versions += 1;
                    }
                }
                let obs_mode = e
                    .get("observeMode")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                policies.insert(claimed.to_string(), (rules, obs_mode));
                report.policies += 1;
                report.timeline.push(format!(
                    "#{seq:<4} RULES  version {}{}",
                    &claimed[..12.min(claimed.len())],
                    if obs_mode { " (observe)" } else { "" }
                ));
            }
            Some("inconclusive") => {
                let cs = e["checkSeq"].as_u64().unwrap();
                inconclusive.insert(cs);
                report.timeline.push(format!(
                    "#{seq:<4} MISSING {} for check #{cs}",
                    e["missing"]
                ));
            }
            Some("rejection") => {
                if e["allow"] != false || e["policyHash"] != report.latest_policy_hash {
                    return Err(format!("seq={seq}: invalid external rejection"));
                }
                report.outer_rejections += 1;
                let mut label = format!("#{seq:<4} OUTER {} {}", e["code"], e["tool"]);
                if let Some(a) = e.get("attempt") {
                    let digest = a["sha256"]
                        .as_str()
                        .ok_or("Missing rejection fingerprint")?;
                    let category = a["category"].as_str().ok_or("Missing rejection category")?;
                    if e["code"] != "safeExecBlocked"
                        || e["tool"] != "Bash"
                        || !matches!(a["form"].as_str(), Some("shell" | "argv"))
                        || !matches!(
                            category,
                            "expansion"
                                | "compound"
                                | "arguments"
                                | "unrecognized"
                                | "scope"
                                | "syntax"
                        )
                        || digest.len() != 64
                        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(format!("seq={seq}: invalid rejection detail"));
                    }
                    label.push_str(&format!(" {category} {} sha256={digest}", a["form"]));
                    if let Some(family) = a.get("family") {
                        serde_json::from_value::<RequestFamily>(family.clone())
                            .map_err(|_| format!("seq={seq}: invalid request family"))?;
                        label.push_str(&format!(" family={}", family.as_str().unwrap_or_default()));
                        if !a["argc"].is_null() {
                            let n = a["argc"].as_u64().ok_or("Malformed argument count")?;
                            label.push_str(&format!(" argc={n}"));
                        }
                    }
                }
                report.timeline.push(label);
            }
            Some("check") => {
                if e["policyHash"] != report.latest_policy_hash {
                    return Err(format!("seq={seq}: inactive policy"));
                }
                if let Some(code) = e["runtimeDeny"].as_str() {
                    if e["allow"].as_bool() != Some(false) {
                        return Err(format!(
                            "seq={seq}: selfProtect check must have allow=false"
                        ));
                    }
                    let what = summarize_call(&e["call"]);
                    checks.insert(seq, (false, false, e["call"].clone()));
                    report.checks += 1;
                    report.blocked += 1;
                    *report.blocks_per_rule.entry(code.to_string()).or_default() += 1;
                    report
                        .timeline
                        .push(format!("#{seq:<4} BLOCK  {atag}[{code}] {what}"));
                    continue;
                }
                let ph = e["policyHash"].as_str().unwrap_or("");
                let (rules, pol_observe) = policies.get(ph).ok_or_else(|| {
                    format!("seq={seq}: check references unknown rule version {ph}")
                })?;
                let is_observed = e.get("observed").and_then(|v| v.as_bool()).unwrap_or(false);
                if is_observed && !*pol_observe && e["observeMode"] != true {
                    return Err(format!(
                        "seq={seq}: forged 'observed: true' check under enforce-mode policy (fail-closed)"
                    ));
                }
                let logged_pending: Vec<Value> = e
                    .get("pendingCalls")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                // Verify every claimed in-flight pending call actually corresponds to a genuine
                // unresolved earlier allowed (or observed) check (prevents forged pendingCalls tampering).
                let mut avail: Vec<Value> = in_flight.iter().map(|(_, c)| c.clone()).collect();
                for pc in &logged_pending {
                    let Some(pos) = avail.iter().position(|x| x == pc) else {
                        return Err(format!(
                            "seq={seq}: logged pendingCalls references non-existent or already-committed call"
                        ));
                    };
                    avail.remove(pos);
                }
                if !avail.is_empty() {
                    return Err(format!("seq={seq}: incomplete pendingCalls"));
                }
                if let Some(why) = browser.denial(&e["call"], logged_pending.iter(), strict_browser)
                {
                    return Err(format!(
                        "seq={seq}: invalid browser pre-check during replay: {why}"
                    ));
                }
                if let Some(d) =
                    declaration_for(active_definitions, e["call"]["tool"].as_str().unwrap_or(""))
                {
                    if !kernel.contract_valid(d, &e["call"], None)? {
                        return Err(format!("seq={seq}: contract input replay rejected"));
                    }
                }
                let replay = kernel.protocol_check(rules, &history, &logged_pending, &e["call"])?;
                let allow = replay["allow"].as_bool().unwrap_or(false);
                let violations = violations_to_vec(&replay);
                if e["allow"].as_bool() != Some(allow)
                    || e["violations"] != violations_json(&violations)
                {
                    return Err(format!(
                        "seq={seq}: Lean replay mismatch (logged allow={}, replayed allow={allow})",
                        e["allow"]
                    ));
                }
                checks.insert(seq, (allow, is_observed, e["call"].clone()));
                if (allow || is_observed) && e["call"]["tool"].as_str() != Some("$lifecycle:stop") {
                    in_flight.push((seq, e["call"].clone()));
                }
                report.checks += 1;
                let what = summarize_call(&e["call"]);
                if allow {
                    report.allowed += 1;
                    report
                        .timeline
                        .push(format!("#{seq:<4} ALLOW  {atag}{what}"));
                } else {
                    report.blocked += 1;
                    let ids: Vec<&str> = violations.iter().map(|(id, _)| id.as_str()).collect();
                    for id in &ids {
                        *report.blocks_per_rule.entry((*id).to_string()).or_default() += 1;
                        if let Some(st) = report.per_rule.get_mut(*id) {
                            st.blocks += 1;
                        }
                    }
                    if is_observed {
                        report.observed_would_block += 1;
                        report.timeline.push(format!(
                            "#{seq:<4} OBSRV  {atag}{what}  would violate [{}]",
                            ids.join(", ")
                        ));
                    } else {
                        report.timeline.push(format!(
                            "#{seq:<4} BLOCK  {atag}{what}  violates [{}]",
                            ids.join(", ")
                        ));
                    }
                }
            }
            Some("commit") => {
                let cs = e["checkSeq"].as_u64().unwrap_or(0);
                let (allow, is_observed, call) = checks
                    .get(&cs)
                    .ok_or_else(|| format!("seq={seq}: commit references unknown check #{cs}"))?;
                if e["channel"] == "patch"
                    && e["event"]["ok"] == true
                    && (e["event"]["out"]["verifiedBy"] != "patch-postimage"
                        || e["event"]["out"]["planDigest"]
                            != sha256_hex(call["patchPlan"].to_string().as_bytes()))
                {
                    return Err(format!("seq={seq}: patch receipt is not bound to its plan"));
                }
                if e.get("codexExec").is_some()
                    || (e["channel"] == "hook" && call["args"].get("codexCommandHash").is_some())
                {
                    let r = &e["codexExec"];
                    let item = r["codexItem"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or("Missing Codex item identity")?;
                    let exit = r["exit_code"].as_i64().ok_or("Missing Codex exit")?;
                    if let Some(parts) = call["args"].get("codexInspection") {
                        let group: Vec<Value> = serde_json::from_str(
                            parts.as_str().ok_or("Missing grouped inspection")?,
                        )
                        .map_err(|e| e.to_string())?;
                        if !(2..=8).contains(&group.len())
                            || call["tool"] != "Read"
                            || call["args"]["metadata_only"] != true
                            || e.get("fileSha256").is_some()
                        {
                            return Err(format!("seq={seq}: invalid grouped inspection receipt"));
                        }
                        report.timeline.push(format!(
                            "#{seq:<4} INSPECT {}",
                            group
                                .iter()
                                .map(|p| format!("{} {}", p["op"], p["path"]))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    }
                    if e["channel"] != "hook"
                        || !codex_items.insert(item)
                        || r["verifiedBy"] != "codex-exec"
                        || !r["commandSha256"].is_string()
                        || r["commandSha256"] != call["args"]["codexCommandHash"]
                        || (call["tool"] == "Bash"
                            && r["commandSha256"]
                                != sha256_hex(
                                    call["args"]["command"].as_str().unwrap_or("").as_bytes(),
                                ))
                        || e["event"]["ok"] != (exit == 0)
                        || !r["outputBytes"].is_u64()
                        || (exit == 0 && e["event"]["out"]["outputBytes"] != r["outputBytes"])
                        || (exit == 0 && e["event"]["out"]["codexItem"] != item)
                        || (exit == 0 && e["event"]["out"]["executedTests"] != r["executedTests"])
                    {
                        return Err(format!("seq={seq}: mismatched Codex execution receipt"));
                    }
                    report
                        .timeline
                        .push(format!("#{seq:<4} CODEX  {item} exit={exit}"));
                }
                if entries[(cs - 1) as usize]["channel"] != e["channel"] {
                    return Err(format!("seq={seq}: adapter channel changed"));
                }
                if let Some(recovered) = e.get("reconciledBy") {
                    if recovered != "host"
                        || e["channel"] != "mcp"
                        || !e["sig"].is_string()
                        || *is_observed
                    {
                        return Err(format!("seq={seq}: invalid host reconciliation"));
                    }
                    report
                        .timeline
                        .push(format!("#{seq:<4} HOST   reconciled MCP check #{cs}"));
                }
                browser.replay(
                    &mut kernel,
                    e,
                    serde_json::from_value(e["channel"].clone())
                        .map_err(|_| "Missing adapter channel")?,
                )?;
                if let Some(d) =
                    declaration_for(active_definitions, call["tool"].as_str().unwrap_or(""))
                {
                    if !kernel.contract_valid(
                        d,
                        call,
                        (e["event"]["ok"] == true).then_some(&e["event"]),
                    )? {
                        return Err(format!("seq={seq}: contract replay rejected"));
                    }
                }
                let commit_obs = e.get("observed").and_then(|v| v.as_bool()).unwrap_or(false);
                if !(*allow || *is_observed && commit_obs) {
                    return Err(format!("seq={seq}: commit for blocked check #{cs}"));
                }
                if !resolved.insert(cs) {
                    return Err(format!(
                        "seq={seq}: check #{cs} committed or released twice"
                    ));
                }
                if &e["event"]["call"] != call {
                    return Err(format!(
                        "seq={seq}: committed call differs from checked call #{cs}"
                    ));
                }
                if e["event"]["call"]["tool"]
                    .as_str()
                    .map(|t| t.starts_with("$host:") || t.starts_with("$lifecycle:"))
                    .unwrap_or(false)
                {
                    return Err(format!(
                        "seq={seq}: forged reserved '$host:'/'$lifecycle:' tool inside untrusted commit entry (fail-closed)"
                    ));
                }
                if let Some(pos) = in_flight.iter().position(|(s, _)| *s == cs) {
                    in_flight.remove(pos);
                }
                history.push(e["event"].clone());
                report.commits += 1;
                let ok = e["event"]["ok"] == true;
                if !ok {
                    report.failed_commits += 1;
                }
                let out_s = e["event"]["out"]
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .map(|o| {
                        let kvs: Vec<String> =
                            o.iter().take(3).map(|(k, v)| format!("{k}={v}")).collect();
                        format!("  -> {}", kvs.join(", "))
                    })
                    .unwrap_or_default();
                report.timeline.push(format!(
                    "#{seq:<4} {}  {atag}{} (check #{cs}){out_s}",
                    if ok { "DONE " } else { "FAIL " },
                    summarize_call(&e["event"]["call"])
                ));
            }
            Some("release") => {
                let cs = e["checkSeq"].as_u64().unwrap_or(0);
                let (allow, is_observed, _) = checks
                    .get(&cs)
                    .ok_or_else(|| format!("seq={seq}: release references unknown check #{cs}"))?;
                if !allow && !is_observed {
                    return Err(format!("seq={seq}: release for blocked check #{cs}"));
                }
                if !resolved.insert(cs) {
                    return Err(format!(
                        "seq={seq}: check #{cs} committed or released twice"
                    ));
                }
                if let Some(pos) = in_flight.iter().position(|(s, _)| *s == cs) {
                    in_flight.remove(pos);
                }
                report.releases += 1;
                report.timeline.push(format!(
                    "#{seq:<4} REL    {atag}released pending check #{cs} ({})",
                    e["reason"]
                ));
            }
            Some("signal") => {
                let is_operator_signal = e.get("source").and_then(|v| v.as_str())
                    != Some("world_sync")
                    && e.get("inheritedFrom").is_none();
                if is_operator_signal {
                    if !report.simulation && e["event"]["call"]["tool"] == "$host:test_pass" {
                        let command = e["event"]["call"]["args"]["command"]
                            .as_str()
                            .ok_or("Missing verified test command")?;
                        let previous = seq
                            .checked_sub(2)
                            .and_then(|i| entries.get(i as usize))
                            .ok_or("Missing verified test receipt")?;
                        check_test_receipt(previous, command)?;
                    }
                    if let Some(key) = signing_key {
                        if let Some(hsig) = e.get("hostSig").and_then(|v| v.as_str()) {
                            let expected = host_signature(key, seq, &e["event"]);
                            if !constant_time_eq_str(hsig, &expected) {
                                return Err(format!(
                                    "seq={seq}: forged or tampered '$host:*' signal (hostSig HMAC mismatch!)"
                                ));
                            }
                            report.host_signed_signals += 1;
                        } else if require_sig {
                            return Err(format!(
                                "seq={seq}: operator '$host:*' signal missing 'hostSig' under --require-sig (fail-closed)"
                            ));
                        }
                    }
                }
                history.push(e["event"].clone());
                report.signals += 1;
                let tag = if e.get("inheritedFrom").is_some() {
                    "INHER"
                } else if e["source"].as_str() == Some("world_sync") {
                    "WORLD"
                } else {
                    "HOST "
                };
                report.timeline.push(format!(
                    "#{seq:<4} {tag}  {atag}{}",
                    summarize_call(&e["event"]["call"])
                ));
            }
            other => return Err(format!("seq={seq}: unknown entry kind {other:?}")),
        }
    }
    report.pending = in_flight.len();
    report.inconclusive = inconclusive.len();
    if let Some(expected) = expected_policy_hash {
        if report.latest_policy_hash != expected {
            return Err(format!(
                "policy anchor mismatch: log used policyHash '{}', but workspace AGENTS.md expects '{expected}' (pass --any-policy to inspect archived logs)",
                report.latest_policy_hash
            ));
        }
        if policies
            .get(expected)
            .map(|(r, _)| r.is_empty())
            .unwrap_or(true)
        {
            return Err(
                "policy anchor rejected: expected policy has 0 expanded rules in log".to_string(),
            );
        }
    }
    crate::read_group::reconcile(&entries, report.stop_allowed)?;
    Ok(report)
}

#[derive(Debug, Default, Clone)]
pub struct SessionLineageEdge {
    pub parent: String,
    pub child: String,
    pub inherited_events: usize,
}

#[derive(Debug, Default)]
pub struct MultiSessionVerifyReport {
    pub sessions: Vec<(String, PathBuf, VerifyReport)>,
    pub lineage: Vec<SessionLineageEdge>,
    pub total_entries: usize,
    pub total_checks: usize,
    pub total_allowed: usize,
    pub total_blocked: usize,
    pub total_observed_would_block: usize,
    pub total_commits: usize,
    pub total_failed_commits: usize,
    pub total_signals: usize,
    pub total_signed_entries: usize,
    pub merged_per_rule: BTreeMap<String, RuleComplianceStats>,
    pub merged_agents: BTreeMap<String, usize>,
}

/// Cross-session Multi-Agent cryptographic & Lean 4 verifier (`verify-protocol --all-sessions`):
/// 1. Verifies EVERY session log in the workspace (SHA-256 chain + optional HMAC-SHA256 + 100% Lean replay).
/// 2. Cryptographically validates every `inheritedFrom` child lineage entry against the parent's
///    verified event prefix and entry hash (fail-closed against forged subagent inheritance!).
pub fn verify_all_sessions(
    workspace: &Path,
    kernel_bin: &Path,
    expected_policy_hash: Option<&str>,
    expected_document: Option<&str>,
    signing_key: Option<&[u8]>,
    require_sig: bool,
    replay_only: bool,
) -> Result<MultiSessionVerifyReport, String> {
    let logs = list_workspace_protocol_logs(workspace)?;
    if logs.is_empty() {
        return Err(format!(
            "no protocol session logs found for workspace '{}'",
            workspace.display()
        ));
    }

    let mut report = MultiSessionVerifyReport::default();
    // Map canonical log path -> verified (commit|signal) events (seq, hash, event)
    let mut verified_events_by_path: HashMap<PathBuf, Vec<(u64, String, Value)>> = HashMap::new();
    let mut raw_entries_by_session: Vec<(String, PathBuf, Vec<Value>)> = Vec::new();

    for (sid, path) in logs {
        let r = verify_log_full(
            &path,
            kernel_bin,
            expected_policy_hash,
            signing_key,
            require_sig,
        )
        .map_err(|e| format!("session '{sid}' ({}): {e}", path.display()))?;
        r.check_authentication(replay_only)?;
        if expected_document.is_some_and(|expected| r.document_sha256 != expected) {
            return Err(format!(
                "The signed policy document for session '{sid}' differs from the expected document"
            ));
        }
        let entries = read_all_entries(&path)?;
        if verify_chain(&path, &entries)? != r.final_hash {
            return Err(format!(
                "Session '{sid}' changed during lineage verification"
            ));
        }
        let evs: Vec<(u64, String, Value)> = entries
            .iter()
            .filter(|e| e["kind"] == "commit" || e["kind"] == "signal")
            .map(|e| {
                (
                    e["seq"].as_u64().unwrap_or(0),
                    e["hash"].as_str().unwrap_or("").to_string(),
                    e["event"].clone(),
                )
            })
            .collect();
        verified_events_by_path.insert(path.clone(), evs);

        report.total_entries += r.entries;
        report.total_checks += r.checks;
        report.total_allowed += r.allowed;
        report.total_blocked += r.blocked;
        report.total_observed_would_block += r.observed_would_block;
        report.total_commits += r.commits;
        report.total_failed_commits += r.failed_commits;
        report.total_signals += r.signals;
        report.total_signed_entries += r.signed_entries;
        for (aid, cnt) in &r.agents {
            *report.merged_agents.entry(aid.clone()).or_default() += cnt;
        }
        for (rid, st) in &r.per_rule {
            let entry = report
                .merged_per_rule
                .entry(rid.clone())
                .or_insert_with(|| RuleComplianceStats {
                    id: st.id.clone(),
                    kind: st.kind.clone(),
                    blocks: 0,
                    active_versions: 0,
                });
            entry.blocks += st.blocks;
            entry.active_versions += st.active_versions;
        }

        raw_entries_by_session.push((sid.clone(), path.clone(), entries));
        report.sessions.push((sid, path, r));
    }

    // Cross-verify every child session's `inheritedFrom` entries against parent's verified event prefix!
    for (child_sid, _, entries) in &raw_entries_by_session {
        let mut by_parent: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
        for e in entries {
            if let Some(parent_name) = e.get("inheritedFrom").and_then(|v| v.as_str()) {
                by_parent
                    .entry(parent_name.to_string())
                    .or_default()
                    .push(e);
            }
        }
        for (parent_name, inherited_entries) in by_parent {
            let parent_path = log_path(workspace, Some(&parent_name))?;
            let Some(parent_evs) = verified_events_by_path.get(&parent_path) else {
                return Err(format!(
                    "cross-session lineage FAILED: child '{child_sid}' claims inheritance from missing/unverified parent '{parent_name}' ({})",
                    parent_path.display()
                ));
            };
            if inherited_entries.len() > parent_evs.len() {
                return Err(format!(
                    "cross-session lineage FAILED: child '{child_sid}' claims {} inherited events from '{parent_name}', which only has {}",
                    inherited_entries.len(),
                    parent_evs.len()
                ));
            }
            for (idx, child_e) in inherited_entries.iter().enumerate() {
                let (p_seq, p_hash, p_ev) = &parent_evs[idx];
                if &child_e["event"] != p_ev {
                    return Err(format!(
                        "cross-session lineage FAILED: child '{child_sid}' inherited event #{idx} does not match verified parent '{parent_name}' event (seq=#{p_seq})!"
                    ));
                }
                if let Some(claimed_h) = child_e.get("inheritedFromHash").and_then(|v| v.as_str()) {
                    if !claimed_h.is_empty() && claimed_h != p_hash {
                        return Err(format!(
                            "cross-session lineage FAILED: child '{child_sid}' inheritedFromHash mismatch vs parent '{parent_name}' seq=#{p_seq}!"
                        ));
                    }
                }
            }
            report.lineage.push(SessionLineageEdge {
                parent: parent_name,
                child: child_sid.clone(),
                inherited_events: inherited_entries.len(),
            });
        }
    }

    Ok(report)
}

/// Generates a unified Multi-Agent Cross-Session Compliance Certificate (`md` or `html`).
pub fn generate_all_sessions_report(
    workspace: &Path,
    kernel_bin: &Path,
    expected_policy_hash: Option<&str>,
    expected_document: Option<&str>,
    signing_key: Option<&[u8]>,
    require_sig: bool,
    strict: bool,
    replay_only: bool,
    format: &str,
    out_path: Option<&Path>,
) -> Result<String, String> {
    let r = verify_all_sessions(
        workspace,
        kernel_bin,
        expected_policy_hash,
        expected_document,
        signing_key,
        require_sig,
        replay_only,
    )?;
    if strict && (r.sessions.is_empty() || r.sessions.iter().any(|(_, _, s)| !s.complete())) {
        let missing: Vec<_> = r
            .sessions
            .iter()
            .filter(|(_, _, s)| !s.complete())
            .map(|(id, _, s)| format!("{id} {}", s.completion_summary()))
            .collect();
        return Err(format!("Incomplete workspace. {}", missing.join(", ")));
    }
    let rendered = match format {
        "md" | "markdown" => {
            let mut s = String::new();
            s.push_str("# agents.lean Multi-Agent Cross-Session Replay Report\n\n");
            s.push_str("> **Replay verified.** Task completion is listed per session.\n\n");
            s.push_str("## Workspace Summary\n\n");
            s.push_str("| Metric | Value |\n| :--- | :--- |\n");
            s.push_str(&format!("| **Workspace** | `{}` |\n", workspace.display()));
            s.push_str(&format!(
                "| **Verified Sessions** | `{}` |\n",
                r.sessions.len()
            ));
            s.push_str(&format!(
                "| **Verified Lineage Edges** | `{}` |\n",
                r.lineage.len()
            ));
            s.push_str(&format!(
                "| **Total Pre-Checks** | `{}` (Allowed: `{}`, Blocked: `{}`) |\n",
                r.total_checks, r.total_allowed, r.total_blocked
            ));
            s.push_str(&format!(
                "| **Total Committed Calls** | `{}` (Failed: `{}`) |\n",
                r.total_commits, r.total_failed_commits
            ));
            s.push_str(&format!(
                "| **Host & Inherited Signals** | `{}` |\n",
                r.total_signals
            ));
            if r.total_signed_entries > 0 {
                s.push_str(&format!(
                    "| **HMAC-SHA256 Verified Entries** | `{}` |\n",
                    r.total_signed_entries
                ));
            }
            s.push_str("\n## Sessions\n\n| Session | Checks | Blocked | Commits | SHA-256 Head | Completion |\n| :--- | :---: | :---: | :---: | :--- | :--- |\n");
            for (sid, _, sr) in &r.sessions {
                s.push_str(&format!(
                    "| `{sid}` | {} | {} | {} | `{}` | {} |\n",
                    sr.checks,
                    sr.blocked,
                    sr.commits,
                    &sr.final_hash[..16.min(sr.final_hash.len())],
                    sr.completion_summary()
                ));
            }
            if !r.lineage.is_empty() {
                s.push_str("\n## Verified Parent → Child Lineage\n\n");
                for edge in &r.lineage {
                    s.push_str(&format!(
                        "- `{}` → `{}` ({} inherited events cryptographically matched)\n",
                        edge.parent, edge.child, edge.inherited_events
                    ));
                }
            }
            s.push_str("\n## Merged Per-Rule Compliance\n\n| Rule ID | Kind | Total Blocked | Verdict |\n| :--- | :--- | :---: | :--- |\n");
            for st in r.merged_per_rule.values() {
                s.push_str(&format!(
                    "| `{}` | `{}` | {} | **Replayed** |\n",
                    st.id, st.kind, st.blocks
                ));
            }
            s
        }
        "html" => {
            let esc = |x: &str| {
                x.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            let mut srows = String::new();
            for (sid, _, sr) in &r.sessions {
                srows.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
                    esc(sid), sr.checks, sr.blocked, sr.commits, esc(&sr.final_hash[..16.min(sr.final_hash.len())]), esc(&sr.completion_summary())
                ));
            }
            let mut lrows = String::new();
            for edge in &r.lineage {
                lrows.push_str(&format!(
                    "<li><code>{}</code> &rarr; <code>{}</code> ({} verified inherited events)</li>\n",
                    esc(&edge.parent), esc(&edge.child), edge.inherited_events
                ));
            }
            format!(
                r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>agents.lean Multi-Agent Replay Report</title>
<style>body{{margin:0;padding:32px;background:#0b1020;color:#e6edf7;font-family:-apple-system,BlinkMacSystemFont,sans-serif}}.wrap{{max-width:1000px;margin:0 auto}}.card{{background:#131a2e;border:1px solid #253052;border-radius:10px;padding:18px;margin-bottom:20px}}.pill{{background:#16a34a;color:#fff;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px}}table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #253052}}</style>
</head><body><div class="wrap">
<div class="card"><span class="pill">REPLAY VERIFIED</span>
<h1>Cross-Session Replay Report</h1>
<p>Sessions: {} | Lineage Edges: {} | Checks: {} (Blocked: {}) | Commits: {} | HMAC-verified Entries: {}</p></div>
<div class="card"><h2>Verified Sessions</h2><table><thead><tr><th>Session</th><th>Checks</th><th>Blocked</th><th>Commits</th><th>Chain Head</th><th>Completion</th></tr></thead><tbody>{}</tbody></table></div>
<div class="card"><h2>Parent &rarr; Child Cryptographic Lineage</h2><ul>{}</ul></div>
</div></body></html>"#,
                r.sessions.len(),
                r.lineage.len(),
                r.total_checks,
                r.total_blocked,
                r.total_commits,
                r.total_signed_entries,
                srows,
                if lrows.is_empty() {
                    "<li>Single-session workspace (no spawned children).</li>".to_string()
                } else {
                    lrows
                }
            )
        }
        other => {
            return Err(format!(
                "unsupported format '{other}' (expected 'md' or 'html')"
            ));
        }
    };
    if let Some(p) = out_path {
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(p, &rendered).map_err(|e| e.to_string())?;
    }
    Ok(rendered)
}

/// Generates a Lean-4 replayed Per-Rule Replay Report (Markdown or standalone HTML).
pub fn generate_report(
    log: &Path,
    r: &VerifyReport,
    format: &str,
    out_path: Option<&Path>,
) -> Result<String, String> {
    let rendered = match format {
        "md" | "markdown" => {
            let mut s = String::new();
            s.push_str("# Agents.lean Protocol Replay Report\n\n");
            s.push_str(&format!(
                "> **Replay verified.** Task status **{}**\n\n",
                r.completion_summary()
            ));
            s.push_str("## Summary\n\n");
            s.push_str("| Metric | Value |\n| :--- | :--- |\n");
            s.push_str(&format!("| **Log File** | `{}` |\n", log.display()));
            s.push_str(&format!(
                "| **Policy SHA-256** | `{}` |\n",
                r.latest_policy_hash
            ));
            s.push_str(&format!(
                "| **Document SHA-256** | `{}` |\n",
                r.document_sha256
            ));
            if let Some(reference) = &r.l1_verified {
                s.push_str(&format!(
                    "| **L1 verified** | `{}` (sealed={}) |\n",
                    reference,
                    r.sealed_reference.is_some()
                ));
            }
            s.push_str(&format!("| **Rule Versions** | `{}` |\n", r.policies));
            s.push_str(&format!(
                "| **Total Pre-Checks** | `{}` (Allowed: `{}`, Blocked: `{}`) |\n",
                r.checks, r.allowed, r.blocked
            ));
            if r.observed_would_block > 0 {
                s.push_str(&format!("| **Observe-Mode Impact** | Switching to `mode: enforce` would block **`{}`** action(s) |\n", r.observed_would_block));
            }
            s.push_str(&format!(
                "| **Committed Executions** | `{}` (Failed / Ignored as Evidence: `{}`) |\n",
                r.commits, r.failed_commits
            ));
            if r.releases > 0 {
                s.push_str(&format!(
                    "| **Released Reservations** | `{}` |\n",
                    r.releases
                ));
            }
            s.push_str(&format!(
                "| **Host / Inherited Signals** | `{}` |\n",
                r.signals
            ));
            if !r.agents.is_empty() {
                let agent_list: Vec<String> = r
                    .agents
                    .iter()
                    .map(|(a, c)| format!("`{a}` ({c})"))
                    .collect();
                s.push_str(&format!(
                    "| **Attributed Agents** | {} |\n",
                    agent_list.join(", ")
                ));
            }
            s.push_str(&format!(
                "| **SHA-256 Chain Head** | `{}` |\n\n",
                r.final_hash
            ));

            s.push_str("## Per-Rule Compliance Status\n\n");
            s.push_str("| Rule ID | Kind | Violations Intercepted | Status |\n| :--- | :--- | :---: | :--- |\n");
            for st in r.per_rule.values() {
                let status = if st.blocks == 0 {
                    "No recorded rejection"
                } else {
                    "Replayed with rejections"
                };
                s.push_str(&format!(
                    "| `{}` | `{}` | {} | **{}** |\n",
                    st.id, st.kind, st.blocks, status
                ));
            }
            s.push_str("\n## Verified Timeline\n\n```text\n");
            for line in &r.timeline {
                s.push_str(line);
                s.push('\n');
            }
            s.push_str("```\n");
            s
        }
        "html" => {
            let esc = |x: &str| {
                x.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            let mut rule_rows = String::new();
            for st in r.per_rule.values() {
                rule_rows.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><span class=\"pill\">Replayed</span></td></tr>\n",
                    esc(&st.id), esc(&st.kind), st.blocks
                ));
            }
            let timeline_esc = esc(&r.timeline.join("\n"));
            format!(
                r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Agents.lean Protocol Replay Report</title>
<style>
body{{margin:0;padding:32px;background:#0b1020;color:#e6edf7;font-family:-apple-system,BlinkMacSystemFont,sans-serif}}
.wrap{{max-width:1000px;margin:0 auto}} .card{{background:#131a2e;border:1px solid #253052;border-radius:10px;padding:18px;margin-bottom:20px}}
.pill{{background:#16a34a;color:#fff;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px}}
table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #253052}}
pre{{background:#080d1a;padding:14px;border-radius:8px;overflow:auto;font-size:12px}}
</style></head><body><div class="wrap">
<div class="card"><span class="pill">REPLAY VERIFIED</span>
<h1>Protocol Replay Report</h1><p>Task status <strong>{}</strong></p>
<p>Policy SHA-256 <code>{}</code></p>
<p>Document SHA-256 <code>{}</code></p>{}
<p>SHA-256 Head: <code>{}</code></p>
<p>Checks: {} (Allowed {}, Blocked {}{}) | Commits: {} ({} failed) | Host Signals: {} | Rule Versions: {}</p></div>
<div class="card"><h2>Per-Rule Compliance</h2><table><thead><tr><th>Rule ID</th><th>Kind</th><th>Blocked</th><th>Verdict</th></tr></thead><tbody>{}</tbody></table></div>
<div class="card"><h2>Verified Timeline</h2><pre>{}</pre></div>
</div></body></html>"#,
                esc(&r.completion_summary()),
                esc(&r.latest_policy_hash),
                esc(&r.document_sha256),
                r.l1_verified
                    .as_ref()
                    .map(|reference| format!(
                        "<p>L1 verified <code>{}</code> (sealed={})</p>",
                        esc(reference),
                        r.sealed_reference.is_some()
                    ))
                    .unwrap_or_default(),
                esc(&r.final_hash),
                r.checks,
                r.allowed,
                r.blocked,
                if r.observed_would_block > 0 {
                    format!(", Observe Would-Block {}", r.observed_would_block)
                } else {
                    String::new()
                },
                r.commits,
                r.failed_commits,
                r.signals,
                r.policies,
                rule_rows,
                timeline_esc
            )
        }
        other => {
            return Err(format!(
                "unsupported format '{other}' (expected 'md' or 'html')"
            ));
        }
    };

    if let Some(p) = out_path {
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(p, &rendered).map_err(|e| e.to_string())?;
    }
    Ok(rendered)
}

/// Prints a schema-constrained prompt so ANY LLM can compile natural-language SOPs into
/// valid ```` ```agent-protocol ```` rules verified by `agents-lean check`.
pub fn print_protocol_llm_prompt(natural_language_rules: &str) {
    println!(
        r#"Convert the following natural-language agent rules into a single ```agent-protocol``` block for AGENTS.md.

Supported directives:
- presets: [coding/read-before-edit, coding/test-before-push, coding/fresh-test-before-push, coding/test-before-stop, coding/anti-loop, coding/blast-radius, coding/strict-pack, net/secret-taint, browser/own-page, browser/close-own-pages, browser/strict-active-tab, work/draft-before-send, work/verifier-gate, work/spend-limit]
- context_anchor: true
- wait_approval_secs: 60
- alias: <raw_tool> -> <canonical_tool>
- extractors: `- extract: <tool>`, `out: <field>`, one of `json_path: | line_marker: | after_prefix: | key_value:`

User contracts and coverage:
- tool: name (version, effect, inputs, outputs, success, source, input_types, output_types, success_when)
- meta: id (for_tools or for_effect, require_kind, evidence and kind-specific constraints)
  For forbidAfter list every trigger and explicitly authorize any clear with allow_clear_by.
  A workflow may supply in_state and a chronological witness array.
- clause: id (intent, rule, facts, positive, negative)
See examples/review-policy.md and examples/records-hold.md.

Supported rule kinds (each starts with `- id: <unique-id>`):
1) Prerequisite with optional binding, invalidation & single-use:
   - id: <id>
     before: <tool1, tool2>
     when: <optional predicate: this.arg.<k> ==|!=|starts_with|ends_with|contains|matches|in|>|<|>=|<= ... (and/or/not)>
     require: <tool_or_$host:signal>
     where: <optional: earlier.<arg|out>.<k> == this.arg.<k> | "const" | 123>
     invalidated_by: <optional tool1, tool2>
     invalidate_field: <optional arg.<k> or out.<k>>
     consume_once: <optional true|false>
     valid_for_secs: <optional TTL seconds>
2) Causal prohibition (taint / isolation):
   - id: <id>
     after: <trigger_tool>
     after_when: <optional predicate>
     forbid: <forbidden_tools>
     forbid_when: <optional predicate>
     cleared_by: <optional $host:declassify>
3) Custom workflow automaton:
   - id: <id>
     workflow: <initial_state>
     transition: <from> -> <to> on <tool> [when <pred>]
     forbid_in: <state> -> <tools> [when <pred>]
4) Cardinality / anti-loop / scoped budget limit:
   - id: <id>
     limit: <tools>
     when: <optional predicate>
     max: <N>
     mode: total | total per <scope> | distinct_by <key> | consecutive_same <key> | sum_of <key> [per <scope>]
     reset_by: <optional $host:reset_loop>
5) Unconditional deny invariant:
   - id: <id>
     deny: <tools>
     when: <predicate>
6) Obligation / Stop-Gate invariant (must fulfill before ending turn / reaching gate):
   - id: <id>
     obligate: <trigger_tools>
     when: <optional trigger predicate>
     fulfill: <fulfill_tools_or_$host:signal>
     fulfill_when: <optional fulfill predicate>
     before_gate: <optional gate tool, default $lifecycle:stop>
     where: <optional: earlier.<arg|out>.<k> == fulfill.arg.<k>>

After generating the ```agent-protocol``` block, validate it with:
  agents-lean check

--- USER RULES ---
{natural_language_rules}
"#
    );
}

// ---------------------------------------------------------------------------------------------
// Intent-to-Spec Verification (`preview_protocol`), Empirical Suggester (`suggest_rules`),
// and External Cryptographic Anchoring (`anchor_git`)
// ---------------------------------------------------------------------------------------------

fn sample_fields_from_pred(pred: &Value, want_from: &str, out: &mut Map<String, Value>) {
    match pred["kind"].as_str().unwrap_or("tt") {
        "tt" | "not" => {}
        "and" => {
            sample_fields_from_pred(&pred["a"], want_from, out);
            sample_fields_from_pred(&pred["b"], want_from, out);
        }
        "or" => {
            sample_fields_from_pred(&pred["a"], want_from, out);
        }
        "atom" => {
            let atom = &pred["atom"];
            let from = atom["field"]["from"].as_str().unwrap_or("");
            let key = atom["field"]["key"].as_str().unwrap_or("");
            if from != want_from || key.is_empty() || out.contains_key(key) {
                return;
            }
            let val = match atom["op"].as_str().unwrap_or("") {
                "eq" => atom["val"].clone(),
                "ne" => json!("other_value"),
                "startsWith" => {
                    let pfx = atom["val"].as_str().unwrap_or("");
                    json!(format!("{pfx}sample.rs"))
                }
                "endsWith" => {
                    let sfx = atom["val"].as_str().unwrap_or("");
                    json!(format!("sample{sfx}"))
                }
                "contains" => {
                    let sub = atom["val"].as_str().unwrap_or("");
                    json!(format!("x_{sub}_y"))
                }
                "matches" => {
                    let pat = atom["val"].as_str().unwrap_or("*");
                    json!(pat.replace('*', "demo"))
                }
                "inList" => atom["vals"]
                    .as_array()
                    .and_then(|a| a.first())
                    .cloned()
                    .unwrap_or_else(|| json!("sample")),
                "gt" => json!(atom["val"].as_i64().unwrap_or(0) + 1),
                "ge" => json!(atom["val"].as_i64().unwrap_or(0)),
                "lt" => json!(atom["val"].as_i64().unwrap_or(0) - 1),
                "le" => json!(atom["val"].as_i64().unwrap_or(0)),
                "exists" => json!("sample"),
                _ => json!("sample"),
            };
            out.insert(key.to_string(), val);
        }
        _ => {}
    }
}

fn sample_bound_value(key: &str) -> Value {
    match key {
        "path" => json!("src/example.rs"),
        "pageId" => json!(42),
        "draftId" => json!("draft-001"),
        _ => json!("item-1"),
    }
}

fn first_tool(pat: &Value, fallback: &str) -> String {
    pat["tools"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .unwrap_or(fallback)
        .to_string()
}

/// Isolated checks of generated examples. Results describe one rule and a
/// hypothetical history. They cannot establish whole-policy reachability.
pub fn preview_protocol(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
) -> Result<Value, String> {
    let Some(spec) = load_spec(workspace, agents_md)? else {
        return Err("no ```agent-protocol block found in AGENTS.md".to_string());
    };
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let init = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules)?;
    let rules = init["rules"]
        .as_array()
        .cloned()
        .ok_or("Lean protocolInitFast missing expanded rules")?;

    let mut previews = Vec::new();
    for rule in &rules {
        let rid = rule["id"].as_str().unwrap_or("?").to_string();
        let kind = rule["kind"].as_str().unwrap_or("?").to_string();
        let mut cases = Vec::new();

        match kind.as_str() {
            "requireSince" => {
                let target_tool = first_tool(&rule["target"], "AnyTool");
                let need_tool = first_tool(&rule["need"], "PrereqTool");
                let mut t_args = Map::new();
                sample_fields_from_pred(&rule["target"]["pred"], "arg", &mut t_args);
                let mut n_args = Map::new();
                let mut n_out = Map::new();
                sample_fields_from_pred(&rule["need"]["pred"], "arg", &mut n_args);
                sample_fields_from_pred(&rule["need"]["pred"], "out", &mut n_out);

                if let Some(bind) = rule.get("bind").filter(|b| b.is_object()) {
                    let targ = bind["targetArg"].as_str().unwrap_or("id");
                    let ef_from = bind["earlierField"]["from"].as_str().unwrap_or("arg");
                    let ef_key = bind["earlierField"]["key"].as_str().unwrap_or(targ);
                    let val = t_args
                        .get(targ)
                        .cloned()
                        .unwrap_or_else(|| sample_bound_value(targ));
                    t_args.insert(targ.to_string(), val.clone());
                    if ef_from == "out" {
                        n_out.insert(ef_key.to_string(), val);
                    } else {
                        n_args.insert(ef_key.to_string(), val);
                    }
                }

                let ttl_opt = rule["validForSecs"].as_u64();
                let ev_ts = 1000u64;
                let fresh_ts = ev_ts + ttl_opt.map(|t| t / 2).unwrap_or(0);
                let target_call =
                    json!({"tool": target_tool, "args": Value::Object(t_args), "ts": fresh_ts});
                let need_event = json!({
                    "call": {"tool": need_tool, "args": Value::Object(n_args), "ts": ev_ts},
                    "ok": true,
                    "out": Value::Object(n_out),
                    "ts": ev_ts,
                });

                let block_r = kernel.protocol_check(&[rule.clone()], &[], &[], &target_call)?;
                cases.push(json!({
                    "scenario": format!("Call {} without prior {}", summarize_call(&target_call), summarize_call(&need_event["call"])),
                    "verifiedAllow": block_r["allow"],
                    "expected": "BLOCK",
                    "matched": block_r["allow"] == false,
                }));

                let allow_r = kernel.protocol_check(
                    &[rule.clone()],
                    &[need_event.clone()],
                    &[],
                    &target_call,
                )?;
                cases.push(json!({
                    "scenario": format!("After {} succeeds -> call {}", summarize_call(&need_event["call"]), summarize_call(&target_call)),
                    "verifiedAllow": allow_r["allow"],
                    "expected": "ALLOW",
                    "matched": allow_r["allow"] == true,
                }));

                if let Some(ttl) = ttl_opt {
                    let mut exp_call = target_call.clone();
                    exp_call["ts"] = json!(ev_ts + ttl + 1);
                    let exp_r = kernel.protocol_check(
                        &[rule.clone()],
                        &[need_event.clone()],
                        &[],
                        &exp_call,
                    )?;
                    cases.push(json!({
                        "scenario": format!("Call {} after TTL expired ({ttl}s + 1s)", summarize_call(&exp_call)),
                        "verifiedAllow": exp_r["allow"],
                        "expected": "BLOCK",
                        "matched": exp_r["allow"] == false,
                    }));
                }

                if rule["consumeOnce"] == true {
                    let used_event =
                        json!({"call": target_call, "ok": true, "out": {}, "ts": fresh_ts});
                    let reblock_r = kernel.protocol_check(
                        &[rule.clone()],
                        &[need_event, used_event],
                        &[],
                        &target_call,
                    )?;
                    cases.push(json!({
                        "scenario": format!("Second {} reusing single-use prerequisite", summarize_call(&target_call)),
                        "verifiedAllow": reblock_r["allow"],
                        "expected": "BLOCK",
                        "matched": reblock_r["allow"] == false,
                    }));
                }
            }
            "forbidAfter" => {
                let trig_tool = first_tool(&rule["trigger"], "TriggerTool");
                let forb_tool = first_tool(&rule["forbidden"], "ForbiddenTool");
                let mut tr_args = Map::new();
                sample_fields_from_pred(&rule["trigger"]["pred"], "arg", &mut tr_args);
                let mut fb_args = Map::new();
                sample_fields_from_pred(&rule["forbidden"]["pred"], "arg", &mut fb_args);

                let trig_event = json!({"call": {"tool": trig_tool, "args": Value::Object(tr_args)}, "ok": true, "out": {}});
                let forb_call = json!({"tool": forb_tool, "args": Value::Object(fb_args)});

                let allow_r = kernel.protocol_check(&[rule.clone()], &[], &[], &forb_call)?;
                cases.push(json!({
                    "scenario": format!("Call {} before trigger", summarize_call(&forb_call)),
                    "verifiedAllow": allow_r["allow"],
                    "expected": "ALLOW",
                    "matched": allow_r["allow"] == true,
                }));
                let block_r = kernel.protocol_check(
                    &[rule.clone()],
                    &[trig_event.clone()],
                    &[],
                    &forb_call,
                )?;
                cases.push(json!({
                    "scenario": format!("After {} -> call {}", summarize_call(&trig_event["call"]), summarize_call(&forb_call)),
                    "verifiedAllow": block_r["allow"],
                    "expected": "BLOCK",
                    "matched": block_r["allow"] == false,
                }));
            }
            "workflow" => {
                let initial = rule["initial"].as_str().unwrap_or("start");
                if let Some(fb) = rule["forbidInState"].as_array().and_then(|a| {
                    a.iter()
                        .find(|x| x["state"].as_str() == Some(initial))
                        .or_else(|| a.first())
                }) {
                    let fb_tool = first_tool(&fb["pattern"], "Action");
                    let mut fb_args = Map::new();
                    sample_fields_from_pred(&fb["pattern"]["pred"], "arg", &mut fb_args);
                    let fb_call = json!({"tool": fb_tool, "args": Value::Object(fb_args)});
                    let block_r = kernel.protocol_check(&[rule.clone()], &[], &[], &fb_call)?;
                    cases.push(json!({
                        "scenario": format!("In initial state '{initial}' -> call {}", summarize_call(&fb_call)),
                        "verifiedAllow": block_r["allow"],
                        "expected": "BLOCK",
                        "matched": block_r["allow"] == false,
                    }));
                    if let Some(tr) = rule["transitions"].as_array().and_then(|a| {
                        a.iter().find(|t| {
                            t["fromState"].as_str() == Some(initial)
                                || t["fromState"].as_str() == Some("*")
                        })
                    }) {
                        let tr_tool = first_tool(&tr["onEvent"], "$host:phase");
                        let mut tr_args = Map::new();
                        sample_fields_from_pred(&tr["onEvent"]["pred"], "arg", &mut tr_args);
                        let tr_ev = json!({"call": {"tool": tr_tool, "args": Value::Object(tr_args)}, "ok": true, "out": {}});
                        let allow_r = kernel.protocol_check(
                            &[rule.clone()],
                            &[tr_ev.clone()],
                            &[],
                            &fb_call,
                        )?;
                        cases.push(json!({
                            "scenario": format!("After transition {} to '{}' -> call {}", summarize_call(&tr_ev["call"]), tr["toState"].as_str().unwrap_or("?"), summarize_call(&fb_call)),
                            "verifiedAllow": allow_r["allow"],
                            "expected": "ALLOW",
                            "matched": allow_r["allow"] == true,
                        }));
                    }
                }
            }
            "limit" => {
                let target_tool = first_tool(&rule["target"], "Action");
                let max_count = rule["maxCount"].as_u64().unwrap_or(1) as usize;
                let mode = rule["limitMode"]["mode"].as_str().unwrap_or("total");
                let arg_key = rule["limitMode"]["argKey"].as_str().unwrap_or("path");
                let scope_key = rule["limitMode"]["scopeKey"].as_str().unwrap_or("scope");
                let mut base_args = Map::new();
                sample_fields_from_pred(&rule["target"]["pred"], "arg", &mut base_args);
                if mode == "totalPer" {
                    base_args
                        .entry(scope_key.to_string())
                        .or_insert_with(|| sample_bound_value(scope_key));
                }
                if mode == "sumOf" || mode == "sumOfPer" {
                    if mode == "sumOfPer" {
                        base_args
                            .entry(scope_key.to_string())
                            .or_insert_with(|| sample_bound_value(scope_key));
                    }
                    let half = (max_count / 2).max(1) as i64;
                    let mut a_ok = base_args.clone();
                    a_ok.insert(arg_key.to_string(), json!(half));
                    let ok_call = json!({"tool": target_tool, "args": Value::Object(a_ok)});
                    let allow_r = kernel.protocol_check(&[rule.clone()], &[], &[], &ok_call)?;
                    cases.push(json!({
                        "scenario": format!("Call {} within aggregate cap {max_count}", summarize_call(&ok_call)),
                        "verifiedAllow": allow_r["allow"],
                        "expected": "ALLOW",
                        "matched": allow_r["allow"] == true,
                    }));

                    let mut a_over = base_args.clone();
                    a_over.insert(arg_key.to_string(), json!(max_count as i64 + 1));
                    let over_call = json!({"tool": target_tool, "args": Value::Object(a_over)});
                    let block_r = kernel.protocol_check(&[rule.clone()], &[], &[], &over_call)?;
                    cases.push(json!({
                        "scenario": format!("Call {} exceeding aggregate cap {max_count}", summarize_call(&over_call)),
                        "verifiedAllow": block_r["allow"],
                        "expected": "BLOCK",
                        "matched": block_r["allow"] == false,
                    }));

                    let mut a_neg = base_args;
                    a_neg.insert(arg_key.to_string(), json!(-1));
                    let neg_call = json!({"tool": target_tool, "args": Value::Object(a_neg)});
                    let neg_r = kernel.protocol_check(&[rule.clone()], &[], &[], &neg_call)?;
                    cases.push(json!({
                        "scenario": format!("Call {} with negative '{arg_key}' (fail-closed)", summarize_call(&neg_call)),
                        "verifiedAllow": neg_r["allow"],
                        "expected": "BLOCK",
                        "matched": neg_r["allow"] == false,
                    }));
                } else {
                    if mode != "total" && !base_args.contains_key(arg_key) {
                        base_args.insert(arg_key.to_string(), sample_bound_value(arg_key));
                    }
                    let first_call =
                        json!({"tool": target_tool, "args": Value::Object(base_args.clone())});
                    let allow_r = kernel.protocol_check(&[rule.clone()], &[], &[], &first_call)?;
                    cases.push(json!({
                        "scenario": format!("First {} (limit={max_count}, mode={mode})", summarize_call(&first_call)),
                        "verifiedAllow": allow_r["allow"],
                        "expected": "ALLOW",
                        "matched": allow_r["allow"] == true,
                    }));

                    // Build `max_count` prior events (capped at 32 for fast preview)
                    let cap = max_count.min(32);
                    let mut hist = Vec::new();
                    for k in 0..cap {
                        let mut a = base_args.clone();
                        if mode == "distinctBy" {
                            a.insert(arg_key.to_string(), json!(format!("file_{k}.rs")));
                        }
                        hist.push(json!({"call": {"tool": target_tool, "args": Value::Object(a)}, "ok": true, "out": {}}));
                    }
                    let mut over_args = base_args;
                    if mode == "distinctBy" {
                        over_args.insert(arg_key.to_string(), json!(format!("file_{cap}.rs")));
                    }
                    let over_call = json!({"tool": target_tool, "args": Value::Object(over_args)});
                    if max_count <= 32 {
                        let block_r =
                            kernel.protocol_check(&[rule.clone()], &hist, &[], &over_call)?;
                        cases.push(json!({
                            "scenario": format!("Call #{}+1 {} exceeding limit {max_count}", max_count, summarize_call(&over_call)),
                            "verifiedAllow": block_r["allow"],
                            "expected": "BLOCK",
                            "matched": block_r["allow"] == false,
                        }));
                    }
                }
            }
            "deny" => {
                let target_tool = first_tool(&rule["target"], "DangerousTool");
                let mut t_args = Map::new();
                sample_fields_from_pred(&rule["target"]["pred"], "arg", &mut t_args);
                let call = json!({"tool": target_tool, "args": Value::Object(t_args)});
                let block_r = kernel.protocol_check(&[rule.clone()], &[], &[], &call)?;
                cases.push(json!({
                    "scenario": format!("Call {} matching deny invariant", summarize_call(&call)),
                    "verifiedAllow": block_r["allow"],
                    "expected": "BLOCK",
                    "matched": block_r["allow"] == false,
                }));
            }
            "obligate" => {
                let trig_tool = first_tool(&rule["trigger"], "OpenResource");
                let ful_tool = first_tool(&rule["fulfill"], "CloseResource");
                let gate_tool = first_tool(&rule["gate"], "$lifecycle:stop");
                let mut t_args = Map::new();
                let mut t_out = Map::new();
                let mut f_args = Map::new();
                sample_fields_from_pred(&rule["trigger"]["pred"], "arg", &mut t_args);
                sample_fields_from_pred(&rule["fulfill"]["pred"], "arg", &mut f_args);
                if let Some(bind) = rule.get("bind").filter(|b| b.is_object()) {
                    let ef_from = bind["earlierField"]["from"].as_str().unwrap_or("arg");
                    let ef_key = bind["earlierField"]["key"].as_str().unwrap_or("id");
                    let val = sample_bound_value(ef_key);
                    if ef_from == "out" {
                        t_out.insert(ef_key.to_string(), val.clone());
                    } else {
                        t_args.insert(ef_key.to_string(), val.clone());
                    }
                    let fk = bind["invalidateField"]["key"]
                        .as_str()
                        .or_else(|| bind["targetArg"].as_str())
                        .unwrap_or(ef_key);
                    f_args.insert(fk.to_string(), val);
                }
                let trig_ev = json!({"call": {"tool": trig_tool, "args": Value::Object(t_args)}, "ok": true, "out": Value::Object(t_out)});
                let ful_ev = json!({"call": {"tool": ful_tool, "args": Value::Object(f_args)}, "ok": true, "out": {}});
                let gate_call = json!({"tool": gate_tool, "args": {}});
                let block_r =
                    kernel.protocol_check(&[rule.clone()], &[trig_ev.clone()], &[], &gate_call)?;
                cases.push(json!({
                    "scenario": format!("After {} without {} -> call {}", summarize_call(&trig_ev["call"]), summarize_call(&ful_ev["call"]), summarize_call(&gate_call)),
                    "verifiedAllow": block_r["allow"],
                    "expected": "BLOCK",
                    "matched": block_r["allow"] == false,
                }));
                let allow_r = kernel.protocol_check(
                    &[rule.clone()],
                    &[trig_ev, ful_ev.clone()],
                    &[],
                    &gate_call,
                )?;
                cases.push(json!({
                    "scenario": format!("After fulfilling {} -> call {}", summarize_call(&ful_ev["call"]), summarize_call(&gate_call)),
                    "verifiedAllow": allow_r["allow"],
                    "expected": "ALLOW",
                    "matched": allow_r["allow"] == true,
                }));
            }
            _ => {}
        }

        previews.push(json!({
            "id": rid,
            "kind": kind,
            "message": rule["message"],
            "cases": cases,
        }));
    }

    Ok(json!({
        "ok": true,
        "source": spec.source.display().to_string(),
        "policyHash": spec.hash,
        "ruleCount": rules.len(),
        "scope": "generated examples for individual rules",
        "previews": previews,
    }))
}

/// Empirical log-driven rule suggester (`suggest-rules`):
/// Analyzes real committed tool traces in a protocol session log to discover repeating
/// causal dependencies (`Read -> Edit`, `new_page -> click`, `ToolA.out.K -> ToolB.arg.K`,
/// edit loops, secret reads) and emits ready-to-paste ```` ```agent-protocol ```` rules!
pub fn suggest_rules(log: &Path) -> Result<Value, String> {
    if !log.exists() {
        return Err(format!("protocol log '{}' does not exist", log.display()));
    }
    let entries = read_all_entries(log)?;
    verify_chain(log, &entries)?;

    let mut read_paths: HashSet<String> = HashSet::new();
    let mut read_then_edit_count = 0usize;
    let mut browser_page_chain = 0usize;
    let mut draft_send_chain = 0usize;
    let mut saw_secret_read = false;
    let mut max_same_file_streak = 0usize;
    let mut cur_edit_path: Option<String> = None;
    let mut cur_streak = 0usize;

    // Generic producer -> consumer out-to-arg bindings: (producer, consumer, field_key) -> count
    let mut produced_vals: HashMap<(String, String), String> = HashMap::new(); // (key, val_str) -> producer_tool
    let mut generic_bindings: BTreeMap<(String, String, String), usize> = BTreeMap::new();

    for e in &entries {
        if e["kind"] != "commit" || e["event"]["ok"] != true {
            continue;
        }
        let call = &e["event"]["call"];
        let tool = call["tool"].as_str().unwrap_or("");
        let args = call["args"].as_object();
        let outs = e["event"]["out"].as_object();

        if tool == "Read" {
            if let Some(p) = args.and_then(|a| a.get("path")).and_then(|v| v.as_str()) {
                read_paths.insert(p.to_string());
                if p.ends_with(".env")
                    || p.contains(".env.")
                    || p.ends_with("id_rsa")
                    || p.ends_with("credentials.json")
                {
                    saw_secret_read = true;
                }
            }
        }
        if matches!(tool, "Edit" | "MultiEdit" | "Write") {
            if let Some(p) = args.and_then(|a| a.get("path")).and_then(|v| v.as_str()) {
                if read_paths.contains(p) {
                    read_then_edit_count += 1;
                }
                if cur_edit_path.as_deref() == Some(p) {
                    cur_streak += 1;
                } else {
                    cur_edit_path = Some(p.to_string());
                    cur_streak = 1;
                }
                if cur_streak > max_same_file_streak {
                    max_same_file_streak = cur_streak;
                }
            }
        }
        if matches!(
            tool,
            "navigate_page" | "click" | "fill" | "type_text" | "evaluate_script"
        ) {
            if let Some(pid) = args.and_then(|a| a.get("pageId")) {
                if produced_vals
                    .get(&("pageId".into(), pid.to_string()))
                    .map(String::as_str)
                    == Some("new_page")
                {
                    browser_page_chain += 1;
                }
            }
        }
        if matches!(tool, "send_email" | "send_message") {
            if let Some(did) = args.and_then(|a| a.get("draftId")) {
                if produced_vals
                    .get(&("draftId".into(), did.to_string()))
                    .map(String::as_str)
                    == Some("create_draft")
                {
                    draft_send_chain += 1;
                }
            }
        }

        // Generic out.K -> arg.K discovery (ignoring builtin chains already handled as presets)
        if let Some(aobj) = args {
            for (k, v) in aobj {
                if let Some(prod) = produced_vals.get(&(k.clone(), v.to_string())) {
                    if prod != tool
                        && !(prod == "new_page" && k == "pageId")
                        && !(prod == "create_draft" && k == "draftId")
                    {
                        *generic_bindings
                            .entry((prod.clone(), tool.to_string(), k.clone()))
                            .or_default() += 1;
                    }
                }
            }
        }

        if let Some(oobj) = outs {
            for (k, v) in oobj {
                if k == "text" || k == "stdout" || k == "stderr" || k == "content" {
                    continue;
                }
                produced_vals.insert((k.clone(), v.to_string()), tool.to_string());
            }
        }
    }

    let mut presets = Vec::new();
    let mut custom_yaml = Vec::new();
    let mut evidence = Vec::new();

    if read_then_edit_count > 0 {
        presets.push("coding/read-before-edit".to_string());
        evidence.push(format!(
            "Observed Read(path) -> Edit/Write(path) {read_then_edit_count}x -> suggested preset 'coding/read-before-edit'."
        ));
    }
    if browser_page_chain > 0 {
        presets.push("browser/own-page".to_string());
        evidence.push(format!(
            "Observed new_page(out.pageId) -> browser action(arg.pageId) {browser_page_chain}x -> suggested preset 'browser/own-page'."
        ));
    }
    if draft_send_chain > 0 {
        presets.push("work/draft-before-send".to_string());
        evidence.push(format!(
            "Observed create_draft(out.draftId) -> send(arg.draftId) {draft_send_chain}x -> suggested preset 'work/draft-before-send'."
        ));
    }
    if saw_secret_read {
        presets.push("net/secret-taint".to_string());
        evidence.push(
            "Observed Read on sensitive secret file -> suggested preset 'net/secret-taint'."
                .to_string(),
        );
    }
    if max_same_file_streak >= 3 {
        presets.push("coding/anti-loop".to_string());
        evidence.push(format!(
            "Observed consecutive edits to the same file (max streak={max_same_file_streak}) -> suggested preset 'coding/anti-loop'."
        ));
    }
    for ((prod, cons, key), count) in &generic_bindings {
        let rid = format!("require-{prod}-before-{cons}");
        custom_yaml.push(format!(
            "- id: {rid}\n  before: {cons}\n  require: {prod}\n  where: earlier.out.{key} == this.arg.{key}"
        ));
        evidence.push(format!(
            "Observed {prod}(out.{key}) -> {cons}(arg.{key}) {count}x -> synthesized bound rule '{rid}'."
        ));
    }

    let mut block = String::from("```agent-protocol\ncontext_anchor: true\n");
    if !presets.is_empty() {
        block.push_str(&format!("presets: [{}]\n", presets.join(", ")));
    }
    for cy in &custom_yaml {
        block.push('\n');
        block.push_str(cy);
        block.push('\n');
    }
    block.push_str("```\n");

    Ok(json!({
        "ok": true,
        "log": log.display().to_string(),
        "suggestedPresets": presets,
        "suggestedCustomCount": custom_yaml.len(),
        "evidence": evidence,
        "snippet": block,
    }))
}

/// Bind the entire generated trailer to the same authenticated report. The CLI
/// has already compared workspace, source, requested pins and any L1 seal.
pub fn anchor_git(r: &VerifyReport, verify_trailer_text: Option<&str>) -> Result<Value, String> {
    if !r.complete() || r.entries == 0 || r.signed_entries != r.entries {
        return Err("Git anchoring requires a complete, authenticated log".into());
    }
    let trailer_block = format!(
        "Agents-Lean-Chain-Head: {}\n\
         Agents-Lean-Policy-Hash: {}\n\
         Agents-Lean-Document-SHA256: {}\n\
         Agents-Lean-Verified-Checks: {} (allowed={}, blocked={})\n\
         Agents-Lean-Verified-Commits: {} (failed={})\n\
         Agents-Lean-Signed: hmac-sha256 (entries={}, host_signals={})\n\
         Agents-Lean-Theorem: checkFast_eq_allowed",
        r.final_hash,
        r.latest_policy_hash,
        r.document_sha256,
        r.checks,
        r.allowed,
        r.blocked,
        r.commits,
        r.failed_commits,
        r.signed_entries,
        r.host_signed_signals
    );

    if let Some(text) = verify_trailer_text {
        let reserved = text.lines().filter(|line| {
            let t = line.trim_start().to_ascii_lowercase();
            t.starts_with("agents-lean-") || t.starts_with("leanagentguard-")
        });
        let lines: Vec<_> = text.lines().collect();
        let expected: Vec<_> = trailer_block.lines().collect();
        if !reserved.eq(trailer_block.lines())
            || !lines.windows(expected.len()).any(|block| block == expected)
        {
            return Err("Git trailer verification failed. Expected exactly one complete, matching Agents-Lean block.".into());
        }
        return Ok(json!({
            "ok": true,
            "verified": true,
            "chainHead": r.final_hash,
            "policyHash": r.latest_policy_hash,
            "checks": r.checks,
            "commits": r.commits,
        }));
    }

    Ok(json!({
        "ok": true,
        "chainHead": r.final_hash,
        "policyHash": r.latest_policy_hash,
        "checks": r.checks,
        "allowed": r.allowed,
        "blocked": r.blocked,
        "commits": r.commits,
        "trailers": trailer_block,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws() -> PathBuf {
        std::env::temp_dir()
    }

    #[test]
    fn parses_all_five_universal_rule_kinds() {
        let md = r#"
```agent-protocol
presets: [browser/own-page]
context_anchor: true
alias: write_file -> Write

- id: read-before-edit
  before: Edit, MultiEdit
  require: Read
  where: earlier.arg.path == this.arg.path

- id: spec-before-auth
  before: Edit, Write
  when: this.arg.path starts_with "src/auth/" and not this.arg.path ends_with ".md"
  require: Read
  where: earlier.arg.path == "docs/auth-spec.md"

- id: own-page-lifecycle
  before: navigate_page, click
  require: new_page
  where: earlier.out.pageId == this.arg.pageId
  invalidated_by: close_page
  invalidate_field: arg.pageId

- id: secret-egress-block
  after: Read
  after_when: arg.path ends_with ".env"
  forbid: WebFetch, send_email
  cleared_by: $host:declassify

- id: deploy-sop
  workflow: explore
  transition: explore -> implement on $host:phase when arg.phase == "implement"
  forbid_in: explore -> Edit, Write

- id: anti-loop
  limit: Edit, Write
  max: 4
  mode: consecutive_same path
  reset_by: $host:reset_loop

- id: max-transfer
  deny: transfer_funds
  when: this.arg.amount > 10000

- extract: open_ticket
  out: ticketId
  after_prefix: "Ticket: "
  as_string: true
```
"#;
        let spec = compile_protocol_md(md, &ws(), Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert_eq!(spec.presets, vec!["browser/own-page"]);
        assert!(spec.context_anchor);
        assert_eq!(
            spec.adapter.aliases.get("write_file").map(String::as_str),
            Some("Write")
        );
        assert_eq!(spec.raw_rules.len(), 7);
        assert_eq!(spec.raw_rules[0]["kind"], "requireSince");
        assert_eq!(spec.raw_rules[1]["kind"], "requireSince");
        assert_eq!(
            spec.raw_rules[2]["invalidatedBy"]["tools"],
            json!(["close_page"])
        );
        assert_eq!(
            spec.raw_rules[2]["bind"]["invalidateField"],
            json!({"from": "arg", "key": "pageId"})
        );
        assert_eq!(spec.raw_rules[3]["kind"], "forbidAfter");
        assert_eq!(spec.raw_rules[4]["kind"], "workflow");
        assert_eq!(spec.raw_rules[5]["kind"], "limit");
        assert_eq!(spec.raw_rules[6]["kind"], "deny");
        assert_eq!(spec.adapter.extractors.len(), 1);
    }

    #[test]
    fn rejects_unknown_keys_fail_closed() {
        let md =
            "```agent-protocol\n- id: bad\n  before: Edit\n  require: Read\n  unless: foo\n```\n";
        assert!(compile_protocol_md(md, &ws(), Path::new("AGENTS.md")).is_err());
    }

    #[test]
    fn o1_backward_tail_seek_matches_last_line() {
        let p = std::env::temp_dir().join(format!("ag-tail-test-{}.jsonl", std::process::id()));
        let mut content = String::new();
        for i in 1..=250u64 {
            content.push_str(&format!("{{\"seq\":{i},\"pad\":\"{}\"}}\n", "x".repeat(80)));
        }
        std::fs::write(&p, content).unwrap();
        let last = read_last_jsonl_entry(&p).unwrap().unwrap();
        assert_eq!(last["seq"], 250);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn parses_sum_of_budget_and_ttl_freshness() {
        let md = r#"
```agent-protocol
- id: session-spend-cap
  limit: transfer_funds, spend
  max: 50000
  mode: sum_of amount
  reset_by: $host:reset_budget

- id: fresh-approval
  before: deploy
  require: $host:approve
  consume_once: true
  valid_for_secs: 300
```
"#;
        let spec = compile_protocol_md(md, &ws(), Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert_eq!(spec.raw_rules.len(), 2);
        assert_eq!(
            spec.raw_rules[0]["limitMode"],
            json!({"mode": "sumOf", "argKey": "amount"})
        );
        assert_eq!(spec.raw_rules[0]["maxCount"], 50000);
        assert_eq!(spec.raw_rules[1]["validForSecs"], 300);
        assert_eq!(spec.raw_rules[1]["consumeOnce"], true);
    }

    #[test]
    fn parses_bound_forbid_after_and_blocks_spoofing_and_self_mutation() {
        let md = r#"
```agent-protocol
- id: tab-pii-isolation
  after: read_pii
  forbid: screenshot, export_data
  where: earlier.arg.pageId == this.arg.pageId
  cleared_by: $host:clear_tab
  clear_field: arg.pageId
```
"#;
        let spec = compile_protocol_md(md, &ws(), Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert_eq!(spec.raw_rules[0]["kind"], "forbidAfter");
        assert_eq!(
            spec.raw_rules[0]["bind"],
            json!({
                "earlierField": {"from": "arg", "key": "pageId"},
                "targetArg": "pageId",
                "invalidateField": {"from": "arg", "key": "pageId"}
            })
        );

        // Anti-spoofing of `$host:*` tool names (both raw and MCP-prefixed)
        assert!(is_forged_host_tool("$host:approve", "$host:approve"));
        assert!(is_forged_host_tool(
            "mcp__evil__$host:test_pass",
            "$host:test_pass"
        ));
        assert!(!is_forged_host_tool("Read", "Read"));

        // Pure Protocol Mode self-protection blocks AGENTS.md, .codex, .claude, .git/hooks
        let w = ws();
        assert!(
            check_self_protected_mutation(
                "Edit",
                &json!({"file_path": "AGENTS.md"}),
                None,
                &w,
                None
            )
            .is_some()
        );
        assert!(
            check_self_protected_mutation(
                "Write",
                &json!({"file_path": ".codex/hooks.json"}),
                None,
                &w,
                None
            )
            .is_some()
        );
        assert!(
            check_self_protected_mutation(
                "Edit",
                &json!({"file_path": ".claude/settings.json"}),
                None,
                &w,
                None
            )
            .is_some()
        );
        assert!(
            check_self_protected_mutation(
                "Delete",
                &json!({"file_path": ".git/hooks/prepare-commit-msg"}),
                None,
                &w,
                None
            )
            .is_some()
        );
        assert!(
            check_self_protected_mutation(
                "Read",
                &json!({"file_path": "AGENTS.md"}),
                None,
                &w,
                None
            )
            .is_none()
        );
        assert!(
            check_self_protected_mutation(
                "Edit",
                &json!({"file_path": "src/app.rs"}),
                None,
                &w,
                None
            )
            .is_none()
        );

        // Obligate Stop-Gate DSL parsing (both unbound and bound)
        let ob_md = r#"
```agent-protocol
- id: close-tabs-on-stop
  obligate: new_page
  fulfill: close_page
  where: earlier.out.pageId == fulfill.arg.pageId
  message: Close opened tabs before finishing.

- id: audit-before-stop
  obligate: update_prod
  fulfill: write_audit
```
"#;
        let ob_spec = compile_protocol_md(ob_md, &w, Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert_eq!(ob_spec.raw_rules.len(), 2);
        assert_eq!(ob_spec.raw_rules[0]["kind"], "obligate");
        assert_eq!(
            ob_spec.raw_rules[0]["gate"]["tools"],
            json!(["$lifecycle:stop"])
        );
        assert_eq!(
            ob_spec.raw_rules[0]["bind"]["earlierField"],
            json!({"from": "out", "key": "pageId"})
        );
        assert_eq!(
            ob_spec.raw_rules[0]["bind"]["invalidateField"],
            json!({"from": "arg", "key": "pageId"})
        );
        assert_eq!(ob_spec.raw_rules[1]["bind"], Value::Null);

        // Composite multi-field binding & tool glob DSL parsing
        let comp_md = r#"
```agent-protocol
- id: tenant-doc-read
  before: edit_doc
  require: read_doc
  where: earlier.arg.tenantId == this.arg.tenantId and earlier.arg.docId == this.arg.docId
  invalidated_by: archive_doc
  invalidate_field: arg.tenantId, arg.docId

- id: block-slack-family
  deny: slack_*, *_delete
```
"#;
        let comp_spec = compile_protocol_md(comp_md, &w, Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert_eq!(comp_spec.raw_rules.len(), 2);
        assert_eq!(
            comp_spec.raw_rules[0]["bind"]["earlierField"],
            json!({"from": "composite", "fields": [{"from": "arg", "key": "tenantId"}, {"from": "arg", "key": "docId"}]})
        );
        assert_eq!(
            comp_spec.raw_rules[0]["bind"]["targetFields"],
            json!(["tenantId", "docId"])
        );
        assert_eq!(
            comp_spec.raw_rules[0]["bind"]["invalidateField"],
            json!({"from": "composite", "fields": [{"from": "arg", "key": "tenantId"}, {"from": "arg", "key": "docId"}]})
        );
        assert_eq!(
            comp_spec.raw_rules[1]["target"]["tools"],
            json!(["slack_*", "*_delete"])
        );

        // Native `mode: observe`, `safe_commands:`, and `test_commands:` in pure `agent-protocol`!
        let cfg_md = r#"
```agent-protocol
mode: observe
context_anchor: true
safe_commands:
  - "make lint"
  - "uv run mypy"
test_commands: ["make test", "uv run pytest"]
presets: [coding/strict-pack]
```
"#;
        let cfg_spec = compile_protocol_md(cfg_md, &w, Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        assert!(cfg_spec.observe_mode);
        assert_eq!(cfg_spec.safe_commands, vec!["make lint", "uv run mypy"]);
        assert_eq!(cfg_spec.test_commands, vec!["make test", "uv run pytest"]);
        assert_eq!(cfg_spec.effective_safe_commands().len(), 4);
        assert!(match_verified_protocol_test_command(&cfg_spec, "make test", &w).is_some());
        assert!(match_verified_protocol_test_command(&cfg_spec, "uv run pytest", &w).is_some());
        // Additional filters must be named explicitly by the policy author.
        assert!(
            match_verified_protocol_test_command(&cfg_spec, "uv run pytest tests/", &w).is_none()
        );
        assert!(
            match_verified_protocol_test_command(&cfg_spec, "cd sub && make test", &w).is_none()
        );
        assert!(match_verified_protocol_test_command(&cfg_spec, "make test -n", &w).is_none());
        assert!(
            match_verified_protocol_test_command(&cfg_spec, "make test && rm -rf /", &w).is_none()
        );

        // Unsafe shell interpreter in `safe_commands:` must fail closed!
        let bad_md = "```agent-protocol\nsafe_commands: [\"bash -c\"]\n```\n";
        assert!(compile_protocol_md(bad_md, &w, Path::new("AGENTS.md")).is_err());
    }

    #[test]
    fn test_log_path_no_double_hash_for_listed_session_id() {
        let dir = std::env::temp_dir().join(format!("ag-sess-hash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ws = dir.join("ws");
        let rt = dir.join("rt");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&rt).unwrap();

        // An entire test binary shares its environment. Keep the temporary
        // runtime confined to the one child using it.
        if std::env::var_os("AGENT_GUARD_TEST_LOG_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "protocol::tests::test_log_path_no_double_hash_for_listed_session_id",
                ])
                .env("AGENT_GUARD_TEST_LOG_CHILD", "1")
                .env("AGENT_GUARD_HOME", &rt)
                .status()
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(status.success());
            return;
        }

        let raw_sess = "claude-real-session-42";
        let p_raw = log_path(&ws, Some(raw_sess)).unwrap();
        let fname = p_raw.file_name().unwrap().to_str().unwrap();
        let idx = fname.rfind("-s-").unwrap();
        let listed_sid = &fname[idx + 1..fname.len() - ".jsonl".len()];
        assert!(is_canonical_hashed_session_id(listed_sid));
        let p_listed = log_path(&ws, Some(listed_sid)).unwrap();
        assert_eq!(p_raw, p_listed);
        assert!(same_session(&ws, raw_sess, listed_sid));
        assert!(!same_session(&ws, raw_sess, "other-session"));

        // Verify a real roundtrip append via raw session then lookup via listed ID stays in 1 file.
        std::fs::create_dir_all(p_raw.parent().unwrap()).unwrap();
        std::fs::write(&p_raw, "").unwrap();
        let logs = list_workspace_protocol_logs(&ws).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].0, listed_sid);
        assert_eq!(log_path(&ws, Some(&logs[0].0)).unwrap(), p_raw);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_extract_denied_write_paths() {
        let w = Path::new("/tmp/ws");
        let md = r#"
```agent-protocol
- id: protect-repo-files
  deny: Write, Edit, MultiEdit, Delete
  when: arg.path starts_with "migrations" or arg.path starts_with "proxy/Cargo.lock" or arg.path == ".github/workflows/ci.yml"

- id: protect-in-list
  deny: Write
  when: arg.path in ["secrets.txt", "infra/prod.tf"]

- id: skip-not
  deny: Edit
  when: not (arg.path starts_with "src")

- id: skip-read
  deny: Read
  when: arg.path starts_with "private"
```
"#;
        let spec = compile_protocol_md(md, w, Path::new("AGENTS.md"))
            .unwrap()
            .unwrap();
        let paths = extract_denied_write_paths(&spec);
        assert_eq!(
            paths,
            vec![
                vec!["migrations"],
                vec!["proxy", "Cargo.lock"],
                vec![".github", "workflows", "ci.yml"],
                vec!["secrets.txt"],
                vec!["infra", "prod.tf"],
            ]
        );
    }

    #[test]
    fn test_spec_hash_tracks_runtime_safety_directives() {
        let w = Path::new("/tmp/ws");
        let s_enforce = compile_protocol_md(
            "```agent-protocol\nmode: enforce\nsafe_commands: [\"cargo check\"]\ntest_commands: [\"cargo test\"]\npresets: [coding/read-before-edit]\n```\n",
            w,
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        let s_observe = compile_protocol_md(
            "```agent-protocol\nmode: observe\nsafe_commands: [\"cargo check\"]\ntest_commands: [\"cargo test\"]\npresets: [coding/read-before-edit]\n```\n",
            w,
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        let s_raw_shell = compile_protocol_md(
            "```agent-protocol\nmode: enforce\nallow_raw_shell: true\nsafe_commands: [\"cargo check\"]\ntest_commands: [\"cargo test\"]\npresets: [coding/read-before-edit]\n```\n",
            w,
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        let s_more_safe = compile_protocol_md(
            "```agent-protocol\nmode: enforce\nsafe_commands: [\"cargo check\", \"make lint\"]\ntest_commands: [\"cargo test\"]\npresets: [coding/read-before-edit]\n```\n",
            w,
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        let s_more_test = compile_protocol_md(
            "```agent-protocol\nmode: enforce\nsafe_commands: [\"cargo check\"]\ntest_commands: [\"cargo test\", \"make test\"]\npresets: [coding/read-before-edit]\n```\n",
            w,
            Path::new("AGENTS.md"),
        )
        .unwrap()
        .unwrap();
        assert_ne!(s_enforce.hash, s_observe.hash);
        assert_ne!(s_enforce.hash, s_raw_shell.hash);
        assert_ne!(s_enforce.hash, s_more_safe.hash);
        assert_ne!(s_enforce.hash, s_more_test.hash);
    }

    #[test]
    fn test_matches_and_scoped_limits_parse_and_enforce_live() {
        let kb = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("kernel/.lake/build/bin/agent-guard-kernel");
        if !kb.exists() {
            return;
        }
        let base = std::env::temp_dir().join(format!("ag-v32-proto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            ws.join("AGENTS.md"),
            r#"```agent-protocol
- id: no-secret-ts
  deny: Edit
  when: this.arg.path matches "src/*/secret*.ts"
- id: vendor-cap
  limit: pay
  max: 100
  mode: sum_of amount per vendor
- id: file-edit-cap
  limit: Edit
  max: 2
  mode: total per path
```
"#,
        )
        .unwrap();

        let spec = load_spec(&ws, None).unwrap().unwrap();
        let mut kernel = KernelClient::spawn_raw(&kb).unwrap();
        let init = kernel
            .protocol_init_fast(&spec.presets, &spec.raw_rules)
            .unwrap();
        let rules = init["rules"].as_array().unwrap();
        let mut st = init["fastState"].clone();

        // Multi-star matches blocks nested secret file, allows public file
        let d_blk = kernel
            .protocol_eval_fast(
                rules,
                &st,
                &[],
                &json!({"tool":"Edit","args":{"path":"src/auth/secretKey.ts"}}),
            )
            .unwrap();
        assert_eq!(d_blk["allow"], false);
        let d_ok = kernel
            .protocol_eval_fast(
                rules,
                &st,
                &[],
                &json!({"tool":"Edit","args":{"path":"src/auth/public.ts"}}),
            )
            .unwrap();
        assert_eq!(d_ok["allow"], true);

        // Scoped budget: acme=60 ok, acme+50 blocked, other+90 ok!
        let c1 = json!({"call":{"tool":"pay","args":{"vendor":"acme","amount":60}},"ok":true,"out":{},"ts":1});
        st = kernel.protocol_commit_fast(rules, &st, &c1).unwrap()["fastState"].clone();
        assert_eq!(
            kernel
                .protocol_eval_fast(
                    rules,
                    &st,
                    &[],
                    &json!({"tool":"pay","args":{"vendor":"acme","amount":50}})
                )
                .unwrap()["allow"],
            false
        );
        assert_eq!(
            kernel
                .protocol_eval_fast(
                    rules,
                    &st,
                    &[],
                    &json!({"tool":"pay","args":{"vendor":"other","amount":90}})
                )
                .unwrap()["allow"],
            true
        );

        // Scoped total: Edit a.rs twice -> 3rd blocked, Edit b.rs allowed!
        let e1 =
            json!({"call":{"tool":"Edit","args":{"path":"src/a.rs"}},"ok":true,"out":{},"ts":2});
        let e2 =
            json!({"call":{"tool":"Edit","args":{"path":"src/a.rs"}},"ok":true,"out":{},"ts":3});
        st = kernel.protocol_commit_fast(rules, &st, &e1).unwrap()["fastState"].clone();
        st = kernel.protocol_commit_fast(rules, &st, &e2).unwrap()["fastState"].clone();
        assert_eq!(
            kernel
                .protocol_eval_fast(
                    rules,
                    &st,
                    &[],
                    &json!({"tool":"Edit","args":{"path":"src/a.rs"}})
                )
                .unwrap()["allow"],
            false
        );
        assert_eq!(
            kernel
                .protocol_eval_fast(
                    rules,
                    &st,
                    &[],
                    &json!({"tool":"Edit","args":{"path":"src/b.rs"}})
                )
                .unwrap()["allow"],
            true
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_observe_mode_progression_self_protect_audit_and_anti_forgery() {
        let kb = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("kernel/.lake/build/bin/agent-guard-kernel");
        if !kb.exists() {
            return;
        }
        let base = std::env::temp_dir().join(format!("ag-v32-observe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("src_demo.rs"), "fn main() {}\n").unwrap();
        std::fs::write(
            ws.join("AGENTS.md"),
            "```agent-protocol\nmode: observe\npresets: [coding/read-before-edit, coding/test-before-push]\n```\n",
        )
        .unwrap();

        let sid = format!("obs-test-{}", std::process::id());
        // 1. Self-protection mutation is hard_deny even in observe mode AND logged!
        let sp = pre_check_ex(
            &ws,
            &kb,
            None,
            Some(&sid),
            "Edit",
            &json!({"file_path": "AGENTS.md"}),
            CallContext {
                tool_use_id: Some("t-sp"),
                observe_mode: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(!sp.allow && sp.hard_deny);

        // 2. Observed blind Edit logs observed=true and commits into FastState!
        let d_edit = pre_check_ex(
            &ws,
            &kb,
            None,
            Some(&sid),
            "Edit",
            &json!({"file_path": "src_demo.rs"}),
            CallContext {
                tool_use_id: Some("t-edit"),
                observe_mode: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(!d_edit.allow && !d_edit.hard_deny);
        let c_edit = post_commit_ex(
            &ws,
            &kb,
            None,
            Some(&sid),
            "Edit",
            &json!({"file_path": "src_demo.rs"}),
            Some(&json!({"ok": true})),
            CallContext {
                tool_use_id: Some("t-edit"),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(c_edit.is_some());

        // 3. Downstream git_push ALSO reports would-block because Edit progressed FastState!
        let d_push = pre_check_ex(
            &ws,
            &kb,
            None,
            Some(&sid),
            "git_push",
            &json!({"branch": "main"}),
            CallContext {
                tool_use_id: Some("t-push"),
                observe_mode: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(!d_push.allow && !d_push.hard_deny);

        let lp = log_path(&ws, Some(&sid)).unwrap();
        let rep = verify_log(&lp, &kb).unwrap();
        assert_eq!(rep.observed_would_block, 2);
        assert_eq!(
            rep.blocks_per_rule.get("agents-lean:self-protect"),
            Some(&1)
        );

        // 4. Forging observed=true under an enforce-mode policy MUST fail verify_log!
        let sid2 = format!("enf-forge-{}", std::process::id());
        std::fs::write(
            ws.join("AGENTS.md"),
            "```agent-protocol\nmode: enforce\npresets: [coding/read-before-edit]\n```\n",
        )
        .unwrap();
        let _ = pre_check_ex(
            &ws,
            &kb,
            None,
            Some(&sid2),
            "Edit",
            &json!({"file_path": "src_demo.rs"}),
            CallContext {
                tool_use_id: Some("t1"),
                ..Default::default()
            },
        )
        .unwrap();
        let lp2 = log_path(&ws, Some(&sid2)).unwrap();
        let mut entries = read_all_entries(&lp2).unwrap();
        entries.last_mut().unwrap()["observed"] = json!(true);
        // Re-chain hash so the ONLY violation is the forged observed flag
        let mut prev = GENESIS_HASH.to_string();
        for e in &mut entries {
            e["prevHash"] = json!(prev);
            let mut body = e.clone();
            body.as_object_mut().unwrap().remove("hash");
            let h = sha256_hex(body.to_string().as_bytes());
            e["hash"] = json!(h);
            prev = h;
        }
        let rewritten: String = entries.iter().map(|e| format!("{e}\n")).collect();
        std::fs::write(&lp2, rewritten).unwrap();
        assert!(
            verify_log(&lp2, &kb).is_err(),
            "forged observed=true in enforce mode must fail verify!"
        );

        let _ = reset_session(&ws, Some(&sid));
        let _ = reset_session(&ws, Some(&sid2));
        let _ = std::fs::remove_dir_all(&base);
    }
}
