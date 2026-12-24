//! Automatic Agent Tool Schema Discovery (`tool_discovery.rs`).
//!
//! Instead of guessing tool names in the dark, `agents.lean` reads the REAL tool catalog
//! exposed by the user's actual Agent / MCP servers:
//! 1. Live passive capture on every `tools/list` response flowing through `proxy` or `proxy-http`.
//! 2. Active one-shot inspection via `agents-lean inspect-tools (--url <HTTP_URL> | -- <STDIO_CMD...>)`.
//! 3. Automatic mismatch detection comparing `AGENTS.md` rules against discovered real tool names
//!    (catching silent typos / naming mismatches like `click` vs `browser_click` immediately!).
//! 4. Automatic schema injection into `agents-lean draft` / `draft --llm` so generated rules
//!    bind to the agent's exact tool names and parameter schemas.

use crate::adapters::normalize_tool_name;
use crate::daemon::{runtime_base_dir, workspace_id};
use crate::http_mcp::{extract_sse_jsonrpc_message, parse_raw_http_response};
use crate::kernel_client::KernelClient;
use crate::protocol;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub arg_keys: Vec<String>,
    #[serde(default)]
    pub required_args: Vec<String>,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCatalog {
    pub tools: BTreeMap<String, DiscoveredTool>,
}

pub fn catalog_path(workspace: &Path) -> Result<PathBuf, String> {
    let ws = workspace_id(workspace)?;
    Ok(runtime_base_dir().join("tools").join(format!("{ws}.json")))
}

pub fn load_catalog(workspace: &Path) -> ToolCatalog {
    let Ok(p) = catalog_path(workspace) else {
        return ToolCatalog::default();
    };
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return ToolCatalog::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_catalog(workspace: &Path, catalog: &ToolCatalog) -> Result<PathBuf, String> {
    let p = catalog_path(workspace)?;
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating '{}': {e}", dir.display()))?;
    }
    let tmp = p.with_extension(format!("json.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(catalog).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, &bytes).map_err(|e| format!("failed writing tool catalog: {e}"))?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    std::fs::rename(&tmp, &p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed saving tool catalog: {e}")
    })?;
    Ok(p)
}

/// Extracts `DiscoveredTool` descriptors from an MCP `tools/list` JSON array (`result.tools`).
pub fn parse_mcp_tools_array(tools_arr: &[Value], source: &str) -> Vec<DiscoveredTool> {
    let mut out = Vec::new();
    for t in tools_arr {
        let Some(name) = t.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if name.is_empty() || matches!(name, "guard_status" | "guard_checklist") {
            continue;
        }
        let description = t
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .chars()
            .take(160)
            .collect();
        let schema = t.get("inputSchema").or_else(|| t.get("parameters"));
        let mut arg_keys = Vec::new();
        if let Some(props) = schema.and_then(|s| s.get("properties")).and_then(|p| p.as_object()) {
            for k in props.keys() {
                arg_keys.push(k.clone());
            }
            arg_keys.sort();
        }
        let mut required_args = Vec::new();
        if let Some(req) = schema.and_then(|s| s.get("required")).and_then(|r| r.as_array()) {
            for r in req.iter().filter_map(|v| v.as_str()) {
                required_args.push(r.to_string());
            }
        }
        out.push(DiscoveredTool {
            name: name.to_string(),
            description,
            arg_keys,
            required_args,
            source: source.to_string(),
        });
    }
    out
}

/// Persists tools discovered from a live `tools/list` response and returns mismatch warnings
/// if any active `AGENTS.md` rule references unknown tool names absent from the agent's real tools!
pub fn record_and_check_mcp_tools(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    source: &str,
    tools_arr: &[Value],
) -> Vec<String> {
    let parsed = parse_mcp_tools_array(tools_arr, source);
    if parsed.is_empty() {
        return Vec::new();
    }
    let mut cat = load_catalog(workspace);
    for t in &parsed {
        cat.tools.insert(t.name.clone(), t.clone());
    }
    let _ = save_catalog(workspace, &cat);
    check_rules_against_catalog(workspace, kernel_bin, agents_md, &cat)
}

/// Checks whether expanded `AGENTS.md` rules reference tool names that don't match ANY
/// discovered tool (helpful against silent tool-name typos like `click` vs `browser_click`!).
pub fn check_rules_against_catalog(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    catalog: &ToolCatalog,
) -> Vec<String> {
    if catalog.tools.is_empty() {
        return Vec::new();
    }
    let Ok(Some(spec)) = protocol::load_spec(workspace, agents_md) else {
        return Vec::new();
    };
    let Ok(mut kernel) = KernelClient::spawn_raw(kernel_bin) else {
        return Vec::new();
    };
    let Ok(init) = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules) else {
        return Vec::new();
    };
    let Some(rules) = init["rules"].as_array() else {
        return Vec::new();
    };

    // Normalize discovered tool names the exact same way `adapters.rs` does!
    let mut normalized_discovered: BTreeSet<String> = BTreeSet::new();
    for raw_name in catalog.tools.keys() {
        normalized_discovered.insert(raw_name.clone());
        normalized_discovered.insert(normalize_tool_name(raw_name, &spec.adapter.aliases));
    }
    // Playwright `browser_tabs` projects into `browser_new_tab` / `browser_select_tab` / `browser_close_tab`
    if normalized_discovered.contains("browser_tabs") {
        normalized_discovered.insert("browser_new_tab".into());
        normalized_discovered.insert("browser_select_tab".into());
        normalized_discovered.insert("browser_close_tab".into());
    }

    let mut warnings = Vec::new();
    for r in rules {
        let rid = r["id"].as_str().unwrap_or("?");
        // Skip official coding/browser multi-ecosystem presets that intentionally list both Chrome & Playwright names
        if rid.starts_with("coding:") || rid.starts_with("net:") || rid.starts_with("browser:") {
            continue;
        }
        let mut referenced: Vec<String> = Vec::new();
        for key in ["target", "need", "trigger", "forbidden", "fulfill", "invalidatedBy"] {
            if let Some(arr) = r.get(key).and_then(|p| p.get("tools")).and_then(|t| t.as_array()) {
                for s in arr.iter().filter_map(|v| v.as_str()) {
                    referenced.push(s.to_string());
                }
            }
        }
        for tool_pat in referenced {
            if tool_pat.starts_with("$host:") || tool_pat.starts_with("$lifecycle:") || tool_pat == "*" {
                continue;
            }
            let matched = if tool_pat.contains('*') {
                normalized_discovered
                    .iter()
                    .any(|d| simple_glob_match(&tool_pat, d))
            } else {
                normalized_discovered.contains(&tool_pat)
            };
            if !matched {
                let suggestions: Vec<&String> = normalized_discovered
                    .iter()
                    .filter(|d| {
                        let dl = d.to_ascii_lowercase();
                        let tl = tool_pat.to_ascii_lowercase();
                        dl.contains(&tl) || tl.contains(&dl)
                    })
                    .take(3)
                    .collect();
                let hint = if suggestions.is_empty() {
                    String::new()
                } else {
                    format!(
                        " (did you mean: {}?)",
                        suggestions
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                warnings.push(format!(
                    "Rule '{rid}' references tool '{tool_pat}', which was NOT found in the agent's discovered tools{hint}"
                ));
            }
        }
    }
    warnings
}

fn simple_glob_match(pat: &str, text: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if let Some(idx) = pat.find('*') {
        let pre = &pat[..idx];
        let suf = &pat[idx + 1..];
        text.len() >= pre.len() + suf.len() && text.starts_with(pre) && text.ends_with(suf)
    } else {
        pat == text
    }
}

/// Active stdio MCP tool inspector: spawns `<cmd...>`, executes `initialize` + `tools/list`,
/// caches discovered tool schemas for the workspace, and returns them.
pub fn inspect_stdio_mcp_tools(
    workspace: &Path,
    cmd: &[String],
) -> Result<Vec<DiscoveredTool>, String> {
    if cmd.is_empty() {
        return Err("MCP command cannot be empty".to_string());
    }
    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .current_dir(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed spawning MCP server '{}': {e}", cmd[0]))?;

    let mut stdin = child.stdin.take().ok_or("MCP stdin unavailable")?;
    let stdout = child.stdout.take().ok_or("MCP stdout unavailable")?;
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "agents.lean", "version": "1.9.0"}
        }
    });
    writeln!(stdin, "{init_req}").map_err(|e| e.to_string())?;
    let notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    writeln!(stdin, "{notif}").map_err(|e| e.to_string())?;
    let list_req = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    writeln!(stdin, "{list_req}").map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())?;
    drop(stdin);

    let mut tools_arr: Vec<Value> = Vec::new();
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if let Ok(msg) = serde_json::from_str::<Value>(line.trim()) {
            if msg.get("id") == Some(&json!(2)) {
                if let Some(arr) = msg
                    .get("result")
                    .and_then(|r| r.get("tools"))
                    .and_then(|t| t.as_array())
                {
                    tools_arr = arr.clone();
                    break;
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();

    let source = format!("stdio:{}", cmd.join(" "));
    let discovered = parse_mcp_tools_array(&tools_arr, &source);
    let mut cat = load_catalog(workspace);
    for t in &discovered {
        cat.tools.insert(t.name.clone(), t.clone());
    }
    save_catalog(workspace, &cat)?;
    Ok(discovered)
}

/// Active Streamable HTTP / SSE MCP tool inspector (`inspect-tools --url <HTTP(S)_URL>`).
pub fn inspect_http_mcp_tools(
    workspace: &Path,
    url: &str,
    headers: &[(String, String)],
) -> Result<Vec<DiscoveredTool>, String> {
    let post_rpc = |payload: &Value, extra_session: Option<&str>| -> Result<(Option<String>, Value), String> {
        let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        let mut all_hdrs = headers.to_vec();
        all_hdrs.push(("Content-Type".into(), "application/json".into()));
        all_hdrs.push(("Accept".into(), "application/json, text/event-stream".into()));
        if let Some(sid) = extra_session {
            all_hdrs.push(("Mcp-Session-Id".into(), sid.to_string()));
        }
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
                .map_err(|e| format!("failed connecting to '{addr}': {e}"))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let mut req = format!(
                "POST {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nContent-Length: {}\r\n",
                body.len()
            );
            for (k, v) in &all_hdrs {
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
            c.args(["-sS", "-i", "--http1.1", "-X", "POST", "--data-binary", "@-"]);
            for (k, v) in &all_hdrs {
                c.arg("-H").arg(format!("{k}: {v}"));
            }
            c.arg(url).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut ch = c.spawn().map_err(|e| format!("curl spawn error: {e}"))?;
            if let Some(mut sin) = ch.stdin.take() {
                let _ = sin.write_all(&body);
            }
            let out = ch.wait_with_output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!("HTTPS request failed: {}", String::from_utf8_lossy(&out.stderr)));
            }
            parse_raw_http_response(&out.stdout)?
        } else {
            return Err(format!("invalid URL '{url}' (expected http:// or https://)"));
        };
        let mcp_sid = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
            .map(|(_, v)| v.clone());
        let val = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .or_else(|| extract_sse_jsonrpc_message(&resp.body, payload.get("id")))
            .ok_or_else(|| format!("unparseable MCP response from '{url}' (HTTP {})", resp.status_code))?;
        Ok((mcp_sid, val))
    };

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "agents.lean", "version": "1.9.0"}
        }
    });
    let (mcp_sid, _) = post_rpc(&init_req, None).unwrap_or((None, Value::Null));
    let list_req = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    let (_, list_resp) = post_rpc(&list_req, mcp_sid.as_deref())?;
    let tools_arr = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();

    let source = format!("http:{url}");
    let discovered = parse_mcp_tools_array(&tools_arr, &source);
    let mut cat = load_catalog(workspace);
    for t in &discovered {
        cat.tools.insert(t.name.clone(), t.clone());
    }
    save_catalog(workspace, &cat)?;
    Ok(discovered)
}

/// Formats discovered real agent tools cleanly for injection into `draft --llm` prompts.
pub fn format_catalog_for_prompt(catalog: &ToolCatalog) -> String {
    if catalog.tools.is_empty() {
        return String::new();
    }
    let mut lines = Vec::new();
    lines.push("Discovered REAL tools from this workspace's Agent / MCP servers (USE THESE EXACT TOOL NAMES & ARGUMENT KEYS):".to_string());
    for t in catalog.tools.values() {
        let args_str = if t.arg_keys.is_empty() {
            "()".to_string()
        } else {
            format!("({})", t.arg_keys.join(", "))
        };
        if t.description.is_empty() {
            lines.push(format!("  - {}{args_str}", t.name));
        } else {
            lines.push(format!("  - {}{args_str}: {}", t.name, t.description));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mcp_tools_and_formats_prompt_catalog() {
        let arr = vec![
            json!({
                "name": "browser_tabs",
                "description": "Manage browser tabs.\nSecond line ignored.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"action": {"type": "string"}, "index": {"type": "integer"}},
                    "required": ["action"]
                }
            }),
            json!({"name": "guard_status", "description": "internal virtual tool"}),
        ];
        let parsed = parse_mcp_tools_array(&arr, "stdio:playwright");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "browser_tabs");
        assert_eq!(parsed[0].arg_keys, vec!["action", "index"]);
        assert_eq!(parsed[0].required_args, vec!["action"]);

        let mut cat = ToolCatalog::default();
        cat.tools.insert(parsed[0].name.clone(), parsed[0].clone());
        let prompt = format_catalog_for_prompt(&cat);
        assert!(prompt.contains("browser_tabs(action, index)"));
    }
}
