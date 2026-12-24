//! Modular Tool Adapter Layer (`adapters.rs`).
//!
//! Decouples ecosystem-specific tool conventions (Claude Code, Cursor, Gemini CLI,
//! Chrome DevTools MCP, Playwright MCP, arbitrary WorkAgent MCP servers) from the
//! domain-independent Lean 4 formal protocol kernel (`AgentGuard/Protocol.lean`).
//!
//! Responsibilities:
//! 1. Normalize tool names (`mcp__<server>__<tool>` -> `<tool>`, optional user aliases).
//! 2. Flatten nested scalar JSON arguments into deterministic dot-keyed `Fields` (`a.b.c`)
//!    and normalize workspace-relative file paths (`path`, `file_path`, `notebook_path`).
//! 3. Determine real post-call execution success (`response_ok`) conservatively (fail-closed).
//! 4. Extract structured & plain-text return values via configurable `Extractor` rules
//!    (`json_path`, `line_marker`, `after_prefix`, `key_value`) plus built-in adapters.

use crate::canonicalizer::canonicalize_path;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Argument keys normalized into canonical workspace-relative `"path"`.
pub const PATH_KEYS: [&str; 4] = ["path", "file_path", "notebook_path", "target_file"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExtractStrategy {
    /// Walk dot-separated JSON path (e.g. `data.page.id` or `structuredContent.pageId`).
    JsonPath(String),
    /// Find the first text line containing `marker`, extract its first integer (or token).
    LineMarker(String),
    /// Extract the first token/integer immediately after `prefix` in any text output.
    AfterPrefix(String),
    /// Scan text for `key=VAL`, `key: VAL`, or `"key": VAL`.
    KeyValue(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Extractor {
    pub tool: String,
    pub out: String,
    pub strategy: ExtractStrategy,
    /// When `true`, extract string token rather than integer if non-numeric.
    #[serde(default)]
    pub as_string: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AdapterConfig {
    pub aliases: BTreeMap<String, String>,
    pub extractors: Vec<Extractor>,
    pub enable_builtin_extractors: bool,
}

impl AdapterConfig {
    pub fn with_builtins() -> Self {
        Self {
            aliases: BTreeMap::new(),
            extractors: Vec::new(),
            enable_builtin_extractors: true,
        }
    }

    pub fn effective_extractors(&self) -> Vec<Extractor> {
        let mut all = self.extractors.clone();
        if self.enable_builtin_extractors {
            all.extend(builtin_extractors());
        }
        all
    }
}

/// Built-in zero-config extractors for common WorkAgent / Browser / Coding MCP tools.
/// User-declared `extract:` entries take precedence because they are evaluated first.
pub fn builtin_extractors() -> Vec<Extractor> {
    vec![
        // Chrome DevTools MCP `new_page`
        Extractor {
            tool: "new_page".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::JsonPath("structuredContent.pageId".into()),
            as_string: false,
        },
        Extractor {
            tool: "new_page".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::JsonPath("pageId".into()),
            as_string: false,
        },
        Extractor {
            tool: "new_page".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::LineMarker("[selected]".into()),
            as_string: false,
        },
        Extractor {
            tool: "new_page".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::KeyValue("pageId".into()),
            as_string: false,
        },
        // Playwright MCP tab opening (`browser_tabs` with action="new" -> canonical `browser_new_tab`)
        Extractor {
            tool: "browser_new_tab".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::JsonPath("structuredContent.pageId".into()),
            as_string: false,
        },
        Extractor {
            tool: "browser_new_tab".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::JsonPath("pageId".into()),
            as_string: false,
        },
        Extractor {
            tool: "browser_new_tab".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::LineMarker("(current)".into()),
            as_string: false,
        },
        Extractor {
            tool: "browser_new_tab".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::LineMarker("[selected]".into()),
            as_string: false,
        },
        Extractor {
            tool: "browser_new_tab".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::KeyValue("index".into()),
            as_string: false,
        },
        Extractor {
            tool: "browser_tabs".into(),
            out: "pageId".into(),
            strategy: ExtractStrategy::LineMarker("(current)".into()),
            as_string: false,
        },
        // Generic draft creation (Email / Slack / PR / Ticket)
        Extractor {
            tool: "create_draft".into(),
            out: "draftId".into(),
            strategy: ExtractStrategy::JsonPath("draftId".into()),
            as_string: true,
        },
        Extractor {
            tool: "create_draft".into(),
            out: "draftId".into(),
            strategy: ExtractStrategy::KeyValue("draftId".into()),
            as_string: true,
        },
    ]
}

/// Normalize raw tool names across MCP, Claude Code, Cursor, Gemini CLI, and custom WorkAgents.
pub fn normalize_tool_name(raw: &str, aliases: &BTreeMap<String, String>) -> String {
    let trimmed = raw.trim();
    if let Some(mapped) = aliases.get(trimmed) {
        return mapped.clone();
    }
    let stripped = if let Some(rest) = trimmed.strip_prefix("mcp__") {
        if let Some((_, tool)) = rest.split_once("__") {
            tool
        } else {
            trimmed
        }
    } else if let Some((_, tool)) = trimmed.split_once(':') {
        if !trimmed.starts_with("$host:") {
            tool
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    if let Some(mapped) = aliases.get(stripped) {
        return mapped.clone();
    }
    // Canonicalize ubiquitous cross-agent file/web tool names (user `alias:` always wins above!)
    match stripped {
        "read_file" | "read_text_file" | "view_file" | "ReadFile" => "Read".to_string(),
        "edit_file"
        | "replace"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "str_replace_editor"
        | "EditFile" => "Edit".to_string(),
        "write_file" | "write_to_file" | "create_file" | "WriteFile" => "Write".to_string(),
        "delete_file" | "remove_file" | "DeleteFile" => "Delete".to_string(),
        "web_fetch" | "fetch_url" => "WebFetch".to_string(),
        _ => stripped.to_string(),
    }
}

pub fn normalize_arg_key(key: &str) -> String {
    if PATH_KEYS.contains(&key) {
        "path".to_string()
    } else {
        key.to_string()
    }
}

/// Canonicalize a path relative to `workspace` (e.g. `src/a.rs`), or `/abs/path` if outside.
pub fn normalize_path_value(raw: &str, base: &Path, workspace: &Path) -> Result<String, String> {
    let segs = canonicalize_path(Path::new(raw), base)?;
    let ws = canonicalize_path(workspace, workspace)?;
    if segs.len() >= ws.len() && segs[..ws.len()] == ws[..] {
        Ok(segs[ws.len()..].join("/"))
    } else {
        Ok(format!("/{}", segs.join("/")))
    }
}

/// Converts a JSON value into a Lean `Protocol.Val`-compatible JSON scalar (`string | int | bool`).
pub fn to_protocol_scalar(v: &Value) -> Option<Value> {
    match v {
        Value::String(s) => Some(json!(s)),
        Value::Bool(b) => Some(json!(b)),
        Value::Number(n) => n.as_i64().map(|i| json!(i)).or_else(|| {
            n.as_f64()
                .filter(|f| f.fract() == 0.0 && f.abs() < 9.0e15)
                .map(|f| json!(f as i64))
        }),
        _ => None,
    }
}

/// Recursively flattens scalar JSON fields into dot-keyed map (capped at depth 4 to avoid blowup).
pub fn flatten_scalars(val: &Value, prefix: &str, depth: usize, out: &mut Map<String, Value>) {
    if depth > 4 {
        return;
    }
    match val {
        Value::Object(obj) => {
            for (k, v) in obj {
                let full = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if let Some(sc) = to_protocol_scalar(v) {
                    out.insert(full, sc);
                } else if v.is_object() {
                    flatten_scalars(v, &full, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// Build the canonical Lean `Call` JSON from a raw tool invocation.
pub fn build_canonical_call(
    tool_name: &str,
    input: &Value,
    base: &Path,
    workspace: &Path,
    adapter: &AdapterConfig,
) -> Value {
    let mut args = Map::new();
    flatten_scalars(input, "", 0, &mut args);
    // Security: NEVER trust LLM-supplied `file_exists`; only the host filesystem sets it!
    args.remove("file_exists");

    let mut raw_target_path: Option<String> = None;
    if let Some(obj) = input.as_object() {
        for key in PATH_KEYS {
            if let Some(raw) = obj.get(key).and_then(|v| v.as_str()) {
                raw_target_path = Some(raw.to_string());
                match normalize_path_value(raw, base, workspace) {
                    Ok(p) => {
                        args.insert("path".to_string(), json!(p));
                    }
                    Err(_) => {
                        args.remove("path");
                    }
                }
                break;
            }
        }
    }

    let mut tool = normalize_tool_name(tool_name, &adapter.aliases);

    // Host ground-truth existence check for `Write`: distinguishes brand-new file creation
    // (`file_exists = false`) from overwriting an existing file/symlink (`file_exists = true`)
    // so `coding/read-before-edit` never deadlocks new-file creation while failing closed on overwrites!
    if tool == "Write" {
        if let Some(ref raw_p) = raw_target_path {
            let p = Path::new(raw_p);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            };
            let exists = resolved.exists() || resolved.symlink_metadata().is_ok();
            args.insert("file_exists".to_string(), json!(exists));
        }
    }

    // Playwright MCP canonicalization: split overloaded `browser_tabs(action=new|select|close, index=N)`
    // into explicit lifecycle tools matching Lean 4 `browser/strict-active-tab` rules!
    if tool == "browser_tabs" {
        if let Some(act) = args
            .get("action")
            .and_then(|v| v.as_str())
            .map(|s| s.to_ascii_lowercase())
        {
            match act.as_str() {
                "new" | "create" | "open" => tool = "browser_new_tab".to_string(),
                "select" | "switch" => tool = "browser_select_tab".to_string(),
                "close" | "delete" => tool = "browser_close_tab".to_string(),
                _ => {}
            }
        }
    }

    // Normalize browser tab/page ID key variants (`page_id`, `tabId`, `tab_id`, `index`) -> `pageId`
    // Note: pagination tools (`list_network_requests`, `list_console_messages`, `get_css_styles`,
    // `performance_analyze_custom_track`) use `pageIdx` for RESULT PAGINATION, NOT browser tab ID!
    let is_browser_tool = matches!(
        tool.as_str(),
        "new_page"
            | "select_page"
            | "close_page"
            | "navigate_page"
            | "click"
            | "fill"
            | "fill_form"
            | "type_text"
            | "hover"
            | "drag"
            | "press_key"
            | "evaluate_script"
            | "screenshot"
            | "take_screenshot"
            | "take_snapshot"
            | "upload_file"
            | "handle_dialog"
            | "resize_page"
            | "emulate"
            | "list_network_requests"
            | "get_network_request"
            | "list_console_messages"
            | "get_console_message"
            | "get_css_styles"
            | "wait_for"
            | "open_devtools"
            | "screencast_start"
            | "take_heapsnapshot"
            | "lighthouse_audit"
            | "performance_start_trace"
            | "performance_stop_trace"
            | "performance_analyze_custom_track"
            | "browser_tabs"
            | "browser_new_tab"
            | "browser_select_tab"
            | "browser_close_tab"
            | "browser_navigate"
            | "browser_click"
            | "browser_type"
            | "browser_fill_form"
            | "browser_press_key"
            | "browser_hover"
            | "browser_drag"
            | "browser_evaluate"
            | "browser_snapshot"
            | "browser_take_screenshot"
            | "browser_file_upload"
            | "browser_handle_dialog"
            | "browser_select_option"
            | "browser_resize"
            | "browser_network_requests"
            | "browser_console_messages"
    );
    let page_idx_is_pagination = matches!(
        tool.as_str(),
        "list_network_requests"
            | "list_console_messages"
            | "get_css_styles"
            | "performance_analyze_custom_track"
    );
    if is_browser_tool && !args.contains_key("pageId") {
        let alts: &[&str] = if page_idx_is_pagination {
            &["page_id", "tabId", "tab_id", "index"]
        } else {
            &["pageIdx", "page_idx", "page_id", "tabId", "tab_id", "index"]
        };
        for alt in alts {
            if let Some(val) = args.get(*alt).cloned() {
                args.insert("pageId".to_string(), val);
                break;
            }
        }
    }

    json!({
        "tool": tool,
        "args": Value::Object(args),
    })
}

/// Conservative check for whether a tool execution genuinely succeeded.
/// Missing response or any error/interrupted/non-zero exit indicator returns `false`.
pub fn response_succeeded(resp: Option<&Value>) -> bool {
    let Some(v) = resp else {
        return false;
    };
    if let Some(o) = v.as_object() {
        for key in ["is_error", "isError", "interrupted", "failed"] {
            if o.get(key).and_then(|x| x.as_bool()) == Some(true) {
                return false;
            }
        }
        if o.get("success").and_then(|x| x.as_bool()) == Some(false) {
            return false;
        }
        if let Some(err) = o.get("error") {
            match err {
                Value::Null | Value::Bool(false) => {}
                Value::String(s) if s.trim().is_empty() => {}
                _ => return false,
            }
        }
        for key in ["exit_code", "exitCode", "returnCode", "return_code"] {
            if let Some(code) = o.get(key).and_then(|x| x.as_i64()) {
                if code != 0 {
                    return false;
                }
            }
        }
        if let Some(meta) = o.get("metadata").and_then(|m| m.as_object()) {
            for key in ["exit_code", "exitCode", "returnCode", "return_code"] {
                if let Some(code) = meta.get(key).and_then(|x| x.as_i64()) {
                    if code != 0 {
                        return false;
                    }
                }
            }
        }
        for key in ["stdout", "stderr", "output"] {
            if let Some(s) = o.get(key).and_then(|x| x.as_str()) {
                if text_indicates_nonzero_exit(s) {
                    return false;
                }
            }
        }
    } else if let Some(s) = v.as_str() {
        if text_indicates_nonzero_exit(s) {
            return false;
        }
    }
    true
}

/// Detect explicit non-zero shell exit banners in plain-text tool outputs (e.g. Codex CLI
/// `"Exit code: 1\nOutput:..."` or Claude `"Exit code 101"`).
pub fn text_indicates_nonzero_exit(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    for prefix in ["exit code:", "exit code ", "exit_code:", "exit_code="] {
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(prefix) {
            let after = rest[pos + prefix.len()..].trim_start();
            let digits: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '-')
                .collect();
            if let Ok(code) = digits.parse::<i64>() {
                if code != 0 {
                    return true;
                }
            }
            rest = &rest[pos + prefix.len()..];
        }
    }
    false
}

fn collect_texts(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|i| collect_texts(i, out)),
        Value::Object(o) => {
            if let Some(t) = o.get("text").and_then(|x| x.as_str()) {
                out.push(t.to_string());
            }
            if let Some(c) = o.get("content") {
                collect_texts(c, out);
            }
            if let Some(r) = o.get("result") {
                collect_texts(r, out);
            }
        }
        _ => {}
    }
}

fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('.') {
        if let Ok(idx) = seg.parse::<usize>() {
            cur = cur.as_array()?.get(idx)?;
        } else {
            cur = cur.as_object()?.get(seg)?;
        }
    }
    Some(cur)
}

fn first_int(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            || (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if let Ok(n) = s[start..i].parse::<i64>() {
                return Some(n);
            }
        }
        i += 1;
    }
    None
}

fn first_token(s: &str) -> Option<String> {
    let trimmed = s.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\''));
    let tok: String = trimmed
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | '"' | '\'' | '}' | ']' | ')'))
        .collect();
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

fn parse_extracted_token(raw: &str, as_string: bool) -> Option<Value> {
    if as_string {
        first_token(raw).map(|s| json!(s))
    } else if let Some(n) = first_int(raw) {
        Some(json!(n))
    } else {
        first_token(raw).map(|s| json!(s))
    }
}

fn extract_kv_from_text(text: &str, key: &str, as_string: bool) -> Option<Value> {
    let patterns = [
        format!("\"{key}\":"),
        format!("{key}:"),
        format!("{key}="),
    ];
    for line in text.lines() {
        for pat in &patterns {
            if let Some(pos) = line.find(pat.as_str()) {
                let rest = &line[pos + pat.len()..];
                if let Some(v) = parse_extracted_token(rest, as_string) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Extract structured & text return values from a tool response using `AdapterConfig`
/// (with optional call arguments so `new_page(background=true)` selects the newest tab ID
/// from real `chrome-devtools-mcp@1.17.0` `structuredContent.pages`).
pub fn extract_tool_outputs_with_args(
    normalized_tool: &str,
    call_args: Option<&Value>,
    resp: Option<&Value>,
    adapter: &AdapterConfig,
) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(raw) = resp else {
        return out;
    };

    // If raw is a JSON-encoded string, parse it into structured Value when possible.
    let parsed_resp = match raw {
        Value::String(s) => serde_json::from_str::<Value>(s)
            .ok()
            .filter(|v| v.is_object() || v.is_array())
            .unwrap_or_else(|| raw.clone()),
        other => other.clone(),
    };

    // 0. Real `chrome-devtools-mcp@1.17.0` `structuredContent.pages` extractor for `new_page` / `browser_new_tab`:
    //    - Foreground (`background != true`): pick the entry with `selected == true`.
    //    - Background (`background == true`): pick the maximum numeric `id` (the newly opened tab).
    if matches!(normalized_tool, "new_page" | "browser_new_tab") {
        let pages_opt = parsed_resp
            .get("structuredContent")
            .and_then(|sc| sc.get("pages"))
            .or_else(|| {
                parsed_resp
                    .get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .and_then(|sc| sc.get("pages"))
            })
            .and_then(|p| p.as_array());
        if let Some(pages) = pages_opt {
            let is_bg = call_args
                .and_then(|a| a.get("background"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let picked = if is_bg {
                pages
                    .iter()
                    .filter_map(|p| p.get("id").and_then(|v| v.as_i64()))
                    .max()
            } else {
                pages
                    .iter()
                    .find(|p| p.get("selected").and_then(|v| v.as_bool()) == Some(true))
                    .and_then(|p| p.get("id").and_then(|v| v.as_i64()))
                    .or_else(|| {
                        pages
                            .iter()
                            .filter_map(|p| p.get("id").and_then(|v| v.as_i64()))
                            .max()
                    })
            };
            if let Some(pid) = picked {
                out.insert("pageId".to_string(), json!(pid));
            }
        }
    }

    // 1. Automatically flatten scalar fields from top-level object & `structuredContent`.
    flatten_scalars(&parsed_resp, "", 0, &mut out);
    if let Some(sc) = parsed_resp.get("structuredContent") {
        flatten_scalars(sc, "", 0, &mut out);
    }

    // 2. Collect text blobs (and try JSON-parsing embedded text payloads too).
    let mut texts = Vec::new();
    collect_texts(&parsed_resp, &mut texts);
    let mut json_candidates: Vec<Value> = vec![parsed_resp.clone()];
    for t in &texts {
        let trimmed = t.trim();
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            if let Ok(jv) = serde_json::from_str::<Value>(trimmed) {
                flatten_scalars(&jv, "", 0, &mut out);
                json_candidates.push(jv);
            }
        }
    }

    // 3. Apply explicit + built-in extractors (first match wins per output key).
    for ex in adapter.effective_extractors() {
        if ex.tool != normalized_tool && ex.tool != "*" {
            continue;
        }
        if out.contains_key(&ex.out) {
            continue;
        }
        let val = match &ex.strategy {
            ExtractStrategy::JsonPath(jp) => json_candidates
                .iter()
                .find_map(|cand| lookup_json_path(cand, jp).and_then(to_protocol_scalar)),
            ExtractStrategy::LineMarker(marker) => texts
                .iter()
                .flat_map(|t| t.lines())
                .find(|line| line.contains(marker.as_str()))
                .and_then(|line| {
                    if ex.as_string {
                        first_token(line).map(|s| json!(s))
                    } else {
                        first_int(line).map(|n| json!(n))
                    }
                }),
            ExtractStrategy::AfterPrefix(prefix) => texts
                .iter()
                .flat_map(|t| t.lines())
                .find_map(|line| {
                    let pos = line.find(prefix.as_str())?;
                    parse_extracted_token(&line[pos + prefix.len()..], ex.as_string)
                }),
            ExtractStrategy::KeyValue(key) => texts
                .iter()
                .find_map(|t| extract_kv_from_text(t, key, ex.as_string)),
        };
        if let Some(v) = val {
            out.insert(ex.out, v);
        }
    }

    out
}

/// Convenience wrapper for callers without call arguments.
#[allow(dead_code)]
pub fn extract_tool_outputs(
    normalized_tool: &str,
    resp: Option<&Value>,
    adapter: &AdapterConfig,
) -> Map<String, Value> {
    extract_tool_outputs_with_args(normalized_tool, None, resp, adapter)
}

/// Extract MCP JSON-RPC response outcome: returns `(ok, Option<Value>)` for Post-Commit.
pub fn extract_mcp_jsonrpc_response(msg: &Value) -> (bool, Option<Value>) {
    if msg.get("error").is_some() && !msg["error"].is_null() {
        return (false, Some(msg.clone()));
    }
    let Some(res) = msg.get("result") else {
        return (false, None);
    };
    let ok = response_succeeded(Some(res));
    (ok, Some(res.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flatten_and_normalize_nested_call() {
        let ws = std::env::temp_dir();
        let mut cfg = AdapterConfig::with_builtins();
        cfg.aliases.insert("browser_nav".into(), "navigate_page".into());

        let call = build_canonical_call(
            "mcp__chrome-devtools__browser_nav",
            &json!({"pageId": 7, "meta": {"host": "example.com"}, "background": false}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(call["tool"], "navigate_page");
        assert_eq!(call["args"]["pageId"], 7);
        assert_eq!(call["args"]["meta.host"], "example.com");
        assert_eq!(call["args"]["background"], false);
    }

    #[test]
    fn test_extract_outputs_multiple_strategies() {
        let cfg = AdapterConfig::with_builtins();

        // 1. Plain text [selected] marker (Chrome DevTools)
        let r1 = json!([{"type": "text", "text": "## Pages\n1: https://a.com\n9: https://b.com [selected]"}]);
        assert_eq!(extract_tool_outputs("new_page", Some(&r1), &cfg)["pageId"], 9);

        // 2. Structured MCP result
        let r2 = json!({"structuredContent": {"pageId": 12}});
        assert_eq!(extract_tool_outputs("new_page", Some(&r2), &cfg)["pageId"], 12);

        // 3. Embedded JSON string in text content (WorkAgent draft tool)
        let r3 = json!({"content": [{"type": "text", "text": "{\"draftId\": \"dr_42\"}"}]});
        assert_eq!(extract_tool_outputs("create_draft", Some(&r3), &cfg)["draftId"], "dr_42");

        // 4. Custom AfterPrefix extractor
        let mut custom = AdapterConfig::default();
        custom.extractors.push(Extractor {
            tool: "open_ticket".into(),
            out: "ticketId".into(),
            strategy: ExtractStrategy::AfterPrefix("Created ticket: ".into()),
            as_string: true,
        });
        let r4 = json!({"content": [{"type": "text", "text": "OK\nCreated ticket: JIRA-108"}]});
        assert_eq!(extract_tool_outputs("open_ticket", Some(&r4), &custom)["ticketId"], "JIRA-108");
    }

    // --- Real-Ecosystem Adapter Contract Test Matrix (Golden Fixtures) ---

    #[test]
    fn contract_claude_code_read_edit_normalization() {
        let ws = std::env::temp_dir();
        let cfg = AdapterConfig::with_builtins();
        let read_call = build_canonical_call(
            "Read",
            &json!({"file_path": ws.join("src/auth/login.rs").to_string_lossy()}),
            &ws,
            &ws,
            &cfg,
        );
        let edit_call = build_canonical_call(
            "Edit",
            &json!({"path": "./src/auth/login.rs", "old_string": "a", "new_string": "b"}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(read_call["tool"], "Read");
        assert_eq!(edit_call["tool"], "Edit");
        assert_eq!(read_call["args"]["path"], edit_call["args"]["path"]);
        assert_eq!(read_call["args"]["path"], "src/auth/login.rs");

        // Brand-new Write sets host-derived `file_exists = false` and strips any LLM spoofing!
        let existing_file = ws.join(format!("ag-exists-test-{}.txt", std::process::id()));
        std::fs::write(&existing_file, "hi").unwrap();
        let w_exist = build_canonical_call(
            "write_file",
            &json!({"file_path": existing_file.to_string_lossy(), "file_exists": false}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(w_exist["tool"], "Write");
        assert_eq!(w_exist["args"]["file_exists"], true);
        let _ = std::fs::remove_file(&existing_file);

        let w_new = build_canonical_call(
            "write_file",
            &json!({"file_path": existing_file.to_string_lossy()}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(w_new["tool"], "Write");
        assert_eq!(w_new["args"]["file_exists"], false);

        // Cross-agent file tool canonicalization (Gemini/Cursor/MCP FS)
        assert_eq!(normalize_tool_name("read_text_file", &cfg.aliases), "Read");
        assert_eq!(normalize_tool_name("replace_file_content", &cfg.aliases), "Edit");
        assert_eq!(normalize_tool_name("view_file", &cfg.aliases), "Read");
    }

    #[test]
    fn contract_cursor_and_gemini_mcp_prefix_stripping() {
        let ws = std::env::temp_dir();
        let cfg = AdapterConfig::with_builtins();
        let c1 = build_canonical_call(
            "mcp__chrome-devtools__navigate_page",
            &json!({"pageId": 7, "url": "https://example.com"}),
            &ws,
            &ws,
            &cfg,
        );
        let c2 = build_canonical_call(
            "chrome-devtools:navigate_page",
            &json!({"pageId": 7, "url": "https://example.com"}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(c1["tool"], "navigate_page");
        assert_eq!(c2["tool"], "navigate_page");
        assert_eq!(c1["args"]["pageId"], 7);
        // Host signals must NEVER have `$host:` stripped!
        assert_eq!(normalize_tool_name("$host:file_changed", &cfg.aliases), "$host:file_changed");
    }

    #[test]
    fn contract_chrome_devtools_and_playwright_mcp_responses() {
        let cfg = AdapterConfig::with_builtins();

        // Chrome DevTools MCP JSON-RPC success with [selected] marker
        let chrome_ok = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "isError": false,
                "content": [{"type": "text", "text": "# new_page response\n## Pages\n1: https://mail.google.com\n14: about:blank [selected]"}]
            }
        });
        let (ok1, res1) = extract_mcp_jsonrpc_response(&chrome_ok);
        assert!(ok1);
        assert_eq!(extract_tool_outputs("new_page", res1.as_ref(), &cfg)["pageId"], 14);

        // Chrome DevTools MCP error must fail-closed (ok == false!)
        let chrome_err = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": {
                "isError": true,
                "content": [{"type": "text", "text": "Target closed"}]
            }
        });
        let (ok2, _) = extract_mcp_jsonrpc_response(&chrome_err);
        assert!(!ok2);

        // JSON-RPC protocol error must fail-closed
        let rpc_err = json!({"jsonrpc": "2.0", "id": 4, "error": {"code": -32602, "message": "Invalid params"}});
        let (ok3, _) = extract_mcp_jsonrpc_response(&rpc_err);
        assert!(!ok3);

        // Playwright MCP `browser_tabs` with `(current)` marker + action normalization
        let ws = std::env::temp_dir();
        let pw_new = build_canonical_call(
            "mcp__playwright__browser_tabs",
            &json!({"action": "new"}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(pw_new["tool"], "browser_new_tab");
        let pw_sel = build_canonical_call(
            "mcp__playwright__browser_tabs",
            &json!({"action": "select", "index": 3}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(pw_sel["tool"], "browser_select_tab");
        assert_eq!(pw_sel["args"]["pageId"], 3);
        let pw_cls = build_canonical_call(
            "mcp__playwright__browser_tabs",
            &json!({"action": "close", "index": 3}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(pw_cls["tool"], "browser_close_tab");
        assert_eq!(pw_cls["args"]["pageId"], 3);

        // Older Chrome DevTools MCP `pageIdx` alias normalizes to `pageId`
        let cd_sel = build_canonical_call(
            "mcp__chrome-devtools__select_page",
            &json!({"pageIdx": 5}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(cd_sel["tool"], "select_page");
        assert_eq!(cd_sel["args"]["pageId"], 5);

        let pw_res = json!({
            "content": [{"type": "text", "text": "Open tabs:\n- 0: [Home] (https://a.test)\n- 3: [Checkout] (https://shop.test) (current)"}]
        });
        assert_eq!(extract_tool_outputs("browser_tabs", Some(&pw_res), &cfg)["pageId"], 3);
        assert_eq!(extract_tool_outputs("browser_new_tab", Some(&pw_res), &cfg)["pageId"], 3);

        // Real chrome-devtools-mcp@1.17.0 `structuredContent.pages` (foreground vs background)
        let fg_resp = json!({
            "structuredContent": {
                "pages": [
                    {"id": 1, "url": "https://bank.test", "title": "Bank", "selected": false},
                    {"id": 2, "url": "https://docs.test", "title": "Docs", "selected": true}
                ]
            }
        });
        assert_eq!(
            extract_tool_outputs_with_args("new_page", Some(&json!({})), Some(&fg_resp), &cfg)["pageId"],
            2
        );
        let bg_resp = json!({
            "structuredContent": {
                "pages": [
                    {"id": 1, "url": "https://bank.test", "title": "Bank", "selected": true},
                    {"id": 3, "url": "https://bg.test", "title": "BG", "selected": false}
                ]
            }
        });
        assert_eq!(
            extract_tool_outputs_with_args(
                "new_page",
                Some(&json!({"background": true})),
                Some(&bg_resp),
                &cfg
            )["pageId"],
            3
        );

        // Pagination `pageIdx` on list_network_requests must NOT collide with browser tab `pageId`!
        let net_list = build_canonical_call(
            "mcp__chrome-devtools__list_network_requests",
            &json!({"pageIdx": 0}),
            &ws,
            &ws,
            &cfg,
        );
        assert_eq!(net_list["tool"], "list_network_requests");
        assert!(net_list["args"].get("pageId").is_none());
    }

    #[test]
    fn contract_workagent_verifier_gate_and_draft_extractors() {
        let cfg = AdapterConfig::with_builtins();

        // B-class semantic verifier returning verdict=pass via JSON text
        let ver_pass = json!({
            "content": [{"type": "text", "text": "{\"verdict\": \"pass\", \"score\": 96}"}]
        });
        let out_pass = extract_tool_outputs("verify_quality", Some(&ver_pass), &cfg);
        assert_eq!(out_pass["verdict"], "pass");
        assert_eq!(out_pass["score"], 96);

        // B-class verifier returning verdict=fail
        let ver_fail = json!({"structuredContent": {"verdict": "fail", "reason": "missing rollback"}});
        let out_fail = extract_tool_outputs("verify_quality", Some(&ver_fail), &cfg);
        assert_eq!(out_fail["verdict"], "fail");

        // Email / Slack draft with key-value plain text output
        let draft_txt = json!({"content": [{"type": "text", "text": "Draft saved successfully.\ndraftId=dr_2026_99\n"}]});
        assert_eq!(extract_tool_outputs("create_draft", Some(&draft_txt), &cfg)["draftId"], "dr_2026_99");

        // Fail-closed response checks (missing / non-zero exit / failed / interrupted)
        assert!(!response_succeeded(None));
        assert!(!response_succeeded(Some(&json!({"exit_code": 1}))));
        assert!(!response_succeeded(Some(&json!({"failed": true}))));
        assert!(!response_succeeded(Some(&json!({"success": false}))));
        assert!(!response_succeeded(Some(&json!({"error": "timeout"}))));
        assert!(response_succeeded(Some(&json!({"exit_code": 0, "stdout": "ok"}))));
    }
}
