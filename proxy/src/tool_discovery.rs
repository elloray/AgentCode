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
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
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
        if let Some(props) = schema
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.as_object())
        {
            for k in props.keys() {
                arg_keys.push(k.clone());
            }
            arg_keys.sort();
        }
        let mut required_args = Vec::new();
        if let Some(req) = schema
            .and_then(|s| s.get("required"))
            .and_then(|r| r.as_array())
        {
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
        for key in [
            "target",
            "need",
            "trigger",
            "forbidden",
            "fulfill",
            "invalidatedBy",
        ] {
            if let Some(arr) = r
                .get(key)
                .and_then(|p| p.get("tools"))
                .and_then(|t| t.as_array())
            {
                for s in arr.iter().filter_map(|v| v.as_str()) {
                    referenced.push(s.to_string());
                }
            }
        }
        for tool_pat in referenced {
            if tool_pat.starts_with("$host:")
                || tool_pat.starts_with("$lifecycle:")
                || tool_pat == "*"
            {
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

/// Active stdio MCP tool inspector: spawns `<cmd...>`, executes `initialize` + `tools/list`
/// with a bounded 8s timeout (so slow/broken MCP servers never hang), caches discovered tool schemas
/// for the workspace, and returns them.
pub fn inspect_stdio_mcp_tools(
    workspace: &Path,
    cmd: &[String],
) -> Result<Vec<DiscoveredTool>, String> {
    if cmd.is_empty() {
        return Err("MCP command cannot be empty".to_string());
    }
    let mut child = crate::daemon::tool_command(&cmd[0])
        .args(&cmd[1..])
        .current_dir(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed spawning MCP server '{}': {e}", cmd[0]))?;

    let mut stdin = child.stdin.take().ok_or("MCP stdin unavailable")?;
    let stdout = child.stdout.take().ok_or("MCP stdout unavailable")?;

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "agents.lean", "version": "2.1.0"}
        }
    });
    let _ = writeln!(stdin, "{init_req}");
    let notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let _ = writeln!(stdin, "{notif}");
    let list_req = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    let _ = writeln!(stdin, "{list_req}");
    let _ = stdin.flush();
    drop(stdin);

    let (tx, rx) = std::sync::mpsc::channel::<Result<Vec<Value>, String>>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut tools_arr: Vec<Value> = Vec::new();
        let mut line = String::new();
        for _ in 0..64 {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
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
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    return;
                }
            }
        }
        let _ = tx.send(Ok(tools_arr));
    });

    let tools_res = match rx.recv_timeout(Duration::from_secs(8)) {
        Ok(r) => r,
        Err(_) => Err(format!(
            "timed out after 8s waiting for MCP tools/list from '{}'",
            cmd[0]
        )),
    };
    let _ = child.kill();
    let _ = child.wait();
    let tools_arr = tools_res?;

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
    let post_rpc = |payload: &Value,
                    extra_session: Option<&str>|
     -> Result<(Option<String>, Value), String> {
        let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        let mut all_hdrs = headers.to_vec();
        all_hdrs.push(("Content-Type".into(), "application/json".into()));
        all_hdrs.push((
            "Accept".into(),
            "application/json, text/event-stream".into(),
        ));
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
                "--data-binary",
                "@-",
            ]);
            for (k, v) in &all_hdrs {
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
                    "HTTPS request failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            parse_raw_http_response(&out.stdout)?
        } else {
            return Err(format!(
                "invalid URL '{url}' (expected http:// or https://)"
            ));
        };
        let mcp_sid = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
            .map(|(_, v)| v.clone());
        let val = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .or_else(|| extract_sse_jsonrpc_message(&resp.body, payload.get("id")))
            .ok_or_else(|| {
                format!(
                    "unparseable MCP response from '{url}' (HTTP {})",
                    resp.status_code
                )
            })?;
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

// ---------------------------------------------------------------------------------------------
// Automatic Workspace MCP Config Scanning (`.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`,
// `.gemini/settings.json`) + Idempotent `wrap-mcp` Guardrail Wrapping
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpTransport {
    Stdio(Vec<String>),
    Http {
        url: String,
        headers: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredMcpServer {
    pub config_file: PathBuf,
    pub server_name: String,
    pub transport: McpTransport,
    pub already_wrapped: bool,
    pub is_user_scope: bool,
}

/// Resolves the user home directory for user-level MCP discovery/wrapping.
/// Honors `AGENT_GUARD_NO_USER_MCP=1` (disables user-scope scanning) and
/// `AGENT_GUARD_USER_HOME` (test/sandbox override) before falling back to `$HOME`.
pub fn user_home_dir() -> Option<PathBuf> {
    if let Ok(flag) = std::env::var("AGENT_GUARD_NO_USER_MCP") {
        let low = flag.trim().to_ascii_lowercase();
        if low == "1" || low == "true" {
            return None;
        }
    }
    if let Ok(ov) = std::env::var("AGENT_GUARD_USER_HOME") {
        let t = ov.trim();
        if t.is_empty() {
            return None;
        }
        return Some(PathBuf::from(t));
    }
    std::env::var_os("HOME").map(PathBuf::from)
}

#[derive(Debug, Clone, Default)]
pub struct WrapMcpReport {
    pub wrapped: Vec<String>,
    pub already_wrapped: Vec<String>,
    pub skipped_http: Vec<String>,
    pub modified_files: Vec<PathBuf>,
}

fn is_guard_proxy_binary(cmd: &str) -> bool {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    matches!(base, "agent-guard-proxy" | "agents-lean")
        || base.starts_with("agent-guard-proxy-")
        || base.starts_with("agent_guard_proxy-")
        || base.starts_with("agents-lean-")
}

fn unwrap_proxy_command(
    command: &str,
    args: &[String],
    env_obj: Option<&serde_json::Map<String, Value>>,
) -> (bool, Option<McpTransport>) {
    if is_guard_proxy_binary(command) && args.first().map(String::as_str) == Some("proxy") {
        let double_dash = args.iter().position(|a| a == "--");
        let flag_slice = match double_dash {
            Some(pos) => &args[1..pos],
            None => &args[1..],
        };
        let mut upstream_url: Option<String> = None;
        let mut cli_headers: Vec<(String, String)> = Vec::new();
        let mut i = 0;
        while i < flag_slice.len() {
            match flag_slice[i].as_str() {
                "--upstream-url" | "--upstream" => {
                    if let Some(u) = flag_slice.get(i + 1) {
                        upstream_url = Some(u.clone());
                        i += 1;
                    }
                }
                "--header" => {
                    if let Some(raw) = flag_slice.get(i + 1) {
                        if let Some((k, v)) = raw.split_once(':') {
                            cli_headers.push((k.trim().to_string(), v.trim().to_string()));
                        }
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(url) = upstream_url {
            let env_json = env_obj
                .and_then(|m| m.get("AGENT_GUARD_UPSTREAM_HEADERS_JSON"))
                .and_then(|v| v.as_str());
            let headers = crate::mcp::merge_upstream_headers(env_json, &cli_headers);
            return (true, Some(McpTransport::Http { url, headers }));
        }
        if let Some(pos) = double_dash {
            let inner: Vec<String> = args[pos + 1..].to_vec();
            if !inner.is_empty() {
                return (true, Some(McpTransport::Stdio(inner)));
            }
        }
        return (true, None);
    }
    let mut full = Vec::with_capacity(1 + args.len());
    full.push(command.to_string());
    full.extend(args.iter().cloned());
    (false, Some(McpTransport::Stdio(full)))
}

fn scan_json_mcp_map(
    path: &Path,
    servers: &serde_json::Map<String, Value>,
    is_user_scope: bool,
) -> Vec<ConfiguredMcpServer> {
    let mut out = Vec::new();
    for (name, cfg) in servers {
        let Some(obj) = cfg.as_object() else {
            continue;
        };
        if let Some(cmd) = obj.get("command").and_then(|v| v.as_str()).map(str::trim) {
            if cmd.is_empty() {
                continue;
            }
            let args: Vec<String> = obj
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let env_obj = obj.get("env").and_then(|v| v.as_object());
            let (wrapped, real_transport) = unwrap_proxy_command(cmd, &args, env_obj);
            if let Some(transport) = real_transport {
                out.push(ConfiguredMcpServer {
                    config_file: path.to_path_buf(),
                    server_name: name.clone(),
                    transport,
                    already_wrapped: wrapped,
                    is_user_scope,
                });
            }
        } else if let Some(url) = obj
            .get("url")
            .or_else(|| obj.get("httpUrl"))
            .or_else(|| obj.get("serverUrl"))
            .and_then(|v| v.as_str())
            .map(str::trim)
        {
            if url.starts_with("http://") || url.starts_with("https://") {
                let mut headers = Vec::new();
                if let Some(hobj) = obj.get("headers").and_then(|v| v.as_object()) {
                    for (k, v) in hobj {
                        if let Some(sv) = v.as_str() {
                            headers.push((k.clone(), sv.to_string()));
                        }
                    }
                }
                out.push(ConfiguredMcpServer {
                    config_file: path.to_path_buf(),
                    server_name: name.clone(),
                    transport: McpTransport::Http {
                        url: url.to_string(),
                        headers,
                    },
                    already_wrapped: false,
                    is_user_scope,
                });
            }
        }
    }
    out
}

fn scan_json_mcp_servers(path: &Path, is_user_scope: bool) -> Vec<ConfiguredMcpServer> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let Some(servers) = root.get("mcpServers").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    scan_json_mcp_map(path, servers, is_user_scope)
}

/// Scans `~/.claude.json` top-level `mcpServers` AND any project-scoped entry under `projects`
/// matching `workspace` (canonical or raw path string).
fn scan_claude_user_json_mcp_servers(path: &Path, workspace: &Path) -> Vec<ConfiguredMcpServer> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(servers) = root.get("mcpServers").and_then(|v| v.as_object()) {
        out.extend(scan_json_mcp_map(path, servers, true));
    }
    if let Some(projects) = root.get("projects").and_then(|v| v.as_object()) {
        let ws_raw = workspace.to_string_lossy().to_string();
        let ws_canon = std::fs::canonicalize(workspace)
            .ok()
            .map(|p| p.to_string_lossy().to_string());
        for (k, proj_val) in projects {
            let matches_ws = k == &ws_raw
                || ws_canon.as_deref() == Some(k.as_str())
                || std::fs::canonicalize(k)
                    .ok()
                    .zip(ws_canon.as_deref())
                    .map(|(kp, wc)| kp.to_string_lossy() == wc)
                    .unwrap_or(false);
            if matches_ws {
                if let Some(pservers) = proj_val.get("mcpServers").and_then(|v| v.as_object()) {
                    out.extend(scan_json_mcp_map(path, pservers, false));
                }
            }
        }
    }
    out
}

fn parse_toml_string_val(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        serde_json::from_str::<String>(t).ok()
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

fn parse_toml_string_array(raw: &str) -> Option<Vec<String>> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return None;
    }
    if let Ok(arr) = serde_json::from_str::<Vec<String>>(t) {
        return Some(arr);
    }
    let inner = &t[1..t.len() - 1];
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        out.push(parse_toml_string_val(p)?);
    }
    Some(out)
}

fn scan_codex_toml_mcp_servers(path: &Path, is_user_scope: bool) -> Vec<ConfiguredMcpServer> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut sections: BTreeMap<String, (Option<String>, Vec<String>, Option<String>)> =
        BTreeMap::new();
    let mut current: Option<String> = None;

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            let hdr = &t[1..t.len() - 1].trim();
            if let Some(rest) = hdr.strip_prefix("mcp_servers.") {
                if !rest.contains('.') {
                    let sname = rest.trim_matches('"').trim_matches('\'').to_string();
                    sections.entry(sname.clone()).or_default();
                    current = Some(sname);
                    continue;
                }
            }
            current = None;
            continue;
        }
        if let Some(ref sname) = current {
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val_no_comment = v.split(" #").next().unwrap_or(v).trim();
                let entry = sections.entry(sname.clone()).or_default();
                match key {
                    "command" => {
                        if let Some(s) = parse_toml_string_val(val_no_comment) {
                            entry.0 = Some(s);
                        }
                    }
                    "args" => {
                        if let Some(arr) = parse_toml_string_array(val_no_comment) {
                            entry.1 = arr;
                        }
                    }
                    "url" => {
                        if let Some(u) = parse_toml_string_val(val_no_comment) {
                            entry.2 = Some(u);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut out = Vec::new();
    for (name, (cmd_opt, args, url_opt)) in sections {
        if let Some(cmd) = cmd_opt {
            let (wrapped, real_transport) = unwrap_proxy_command(&cmd, &args, None);
            if let Some(transport) = real_transport {
                out.push(ConfiguredMcpServer {
                    config_file: path.to_path_buf(),
                    server_name: name,
                    transport,
                    already_wrapped: wrapped,
                    is_user_scope,
                });
            }
        } else if let Some(url) = url_opt {
            if url.starts_with("http://") || url.starts_with("https://") {
                out.push(ConfiguredMcpServer {
                    config_file: path.to_path_buf(),
                    server_name: name,
                    transport: McpTransport::Http {
                        url,
                        headers: Vec::new(),
                    },
                    already_wrapped: false,
                    is_user_scope,
                });
            }
        }
    }
    out
}

/// Automatically discovers all MCP servers configured in standard project agent configs:
/// `.mcp.json` (Claude Code), `.cursor/mcp.json` (Cursor), `.gemini/settings.json` (Gemini CLI),
/// and `.codex/config.toml` (OpenAI Codex CLI).
pub fn discover_workspace_mcp_configs(workspace: &Path) -> Vec<ConfiguredMcpServer> {
    let mut out = Vec::new();
    for rel in [".mcp.json", ".cursor/mcp.json", ".gemini/settings.json"] {
        let p = workspace.join(rel);
        if p.exists() {
            out.extend(scan_json_mcp_servers(&p, false));
        }
    }
    let codex_toml = workspace.join(".codex").join("config.toml");
    if codex_toml.exists() {
        out.extend(scan_codex_toml_mcp_servers(&codex_toml, false));
    }
    out
}

/// Automatically discovers user-level MCP servers in `~/.claude.json`, `~/.cursor/mcp.json`,
/// `~/.gemini/settings.json`, and `~/.codex/config.toml`.
pub fn discover_user_mcp_configs(workspace: &Path) -> Vec<ConfiguredMcpServer> {
    let Some(home) = user_home_dir() else {
        return Vec::new();
    };
    let same_path = |a: &Path, b: &Path| -> bool {
        if a == b {
            return true;
        }
        matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(pa), Ok(pb)) if pa == pb
        )
    };
    let mut out = Vec::new();
    let claude_json = home.join(".claude.json");
    if claude_json.exists() {
        out.extend(scan_claude_user_json_mcp_servers(&claude_json, workspace));
    }
    for rel in [".cursor/mcp.json", ".gemini/settings.json"] {
        let p = home.join(rel);
        if p.exists() && !same_path(&p, &workspace.join(rel)) {
            out.extend(scan_json_mcp_servers(&p, true));
        }
    }
    let codex_toml = home.join(".codex").join("config.toml");
    if codex_toml.exists() && !same_path(&codex_toml, &workspace.join(".codex").join("config.toml"))
    {
        out.extend(scan_codex_toml_mcp_servers(&codex_toml, true));
    }
    out
}

/// Automatically inspects every MCP server configured in the workspace's (and optionally user's)
/// agent config files, caches all discovered tools, and returns `(inspected_sources, discovered_tools, warnings)`.
pub fn inspect_all_workspace_mcp_configs(
    workspace: &Path,
    include_user: bool,
) -> (Vec<String>, Vec<DiscoveredTool>, Vec<String>) {
    let mut servers = discover_workspace_mcp_configs(workspace);
    if include_user {
        servers.extend(discover_user_mcp_configs(workspace));
    }

    // Deduplicate identical transports so a server present in both scopes is only probed once.
    let mut seen_transports: Vec<McpTransport> = Vec::new();
    let mut unique_servers = Vec::new();
    for srv in servers {
        if !seen_transports.iter().any(|t| t == &srv.transport) {
            seen_transports.push(srv.transport.clone());
            unique_servers.push(srv);
        }
    }

    let mut sources = Vec::new();
    let mut all_tools = Vec::new();
    let mut errors = Vec::new();
    let user_home = user_home_dir();

    for srv in unique_servers {
        let scope_tag = if srv.is_user_scope { "user" } else { "project" };
        let rel_display = if srv.is_user_scope {
            if let Some(ref home) = user_home {
                if let Ok(r) = srv.config_file.strip_prefix(home) {
                    format!("~/{}", r.display())
                } else {
                    srv.config_file.display().to_string()
                }
            } else {
                srv.config_file.display().to_string()
            }
        } else {
            srv.config_file
                .strip_prefix(workspace)
                .unwrap_or(&srv.config_file)
                .display()
                .to_string()
        };
        let label = format!("[{scope_tag}] {} ({rel_display})", srv.server_name);
        match srv.transport {
            McpTransport::Stdio(cmd) => match inspect_stdio_mcp_tools(workspace, &cmd) {
                Ok(tools) => {
                    sources.push(format!("{label}: {} tool(s)", tools.len()));
                    all_tools.extend(tools);
                }
                Err(e) => errors.push(format!("failed inspecting {label}: {e}")),
            },
            McpTransport::Http { url, headers } => {
                match inspect_http_mcp_tools(workspace, &url, &headers) {
                    Ok(tools) => {
                        sources.push(format!("{label}: {} tool(s)", tools.len()));
                        all_tools.extend(tools);
                    }
                    Err(e) => errors.push(format!("failed inspecting {label} ({url}): {e}")),
                }
            }
        }
    }
    (sources, all_tools, errors)
}

fn build_wrapped_proxy_args(
    workspace: &Path,
    kernel_bin: &Path,
    portable: bool,
    force_dot_workspace: bool,
    orig_cmd: &str,
    orig_args: &[String],
) -> Result<(String, Vec<String>), String> {
    let ws_str = if portable || force_dot_workspace {
        ".".to_string()
    } else {
        workspace.display().to_string()
    };
    let (proxy_cmd, mut proxy_args) = if portable {
        (
            "agents-lean".to_string(),
            vec![
                "proxy".to_string(),
                "--workspace".to_string(),
                ws_str,
                "--".to_string(),
            ],
        )
    } else {
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving current executable: {e}"))?;
        (
            exe.display().to_string(),
            vec![
                "proxy".to_string(),
                "--workspace".to_string(),
                ws_str,
                "--kernel".to_string(),
                kernel_bin.display().to_string(),
                "--".to_string(),
            ],
        )
    };
    proxy_args.push(orig_cmd.to_string());
    proxy_args.extend(orig_args.iter().cloned());
    Ok((proxy_cmd, proxy_args))
}

fn build_wrapped_http_proxy_args(
    workspace: &Path,
    kernel_bin: &Path,
    portable: bool,
    force_dot_workspace: bool,
    upstream_url: &str,
) -> Result<(String, Vec<String>), String> {
    let ws_str = if portable || force_dot_workspace {
        ".".to_string()
    } else {
        workspace.display().to_string()
    };
    if portable {
        Ok((
            "agents-lean".to_string(),
            vec![
                "proxy".to_string(),
                "--workspace".to_string(),
                ws_str,
                "--upstream-url".to_string(),
                upstream_url.to_string(),
            ],
        ))
    } else {
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving current executable: {e}"))?;
        Ok((
            exe.display().to_string(),
            vec![
                "proxy".to_string(),
                "--workspace".to_string(),
                ws_str,
                "--kernel".to_string(),
                kernel_bin.display().to_string(),
                "--upstream-url".to_string(),
                upstream_url.to_string(),
            ],
        ))
    }
}

fn codex_http_has_native_auth(raw: &str, server_name: &str) -> bool {
    let mut in_target = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            let hdr = t[1..t.len() - 1].trim();
            if let Some(rest) = hdr.strip_prefix("mcp_servers.") {
                if let Some((sec, sub)) = rest.split_once('.') {
                    let sname = sec.trim_matches('"').trim_matches('\'');
                    if sname == server_name
                        && matches!(sub.trim(), "http_headers" | "env_http_headers")
                    {
                        return true;
                    }
                    in_target = false;
                } else {
                    let sname = rest.trim_matches('"').trim_matches('\'');
                    in_target = sname == server_name;
                }
            } else {
                in_target = false;
            }
            continue;
        }
        if in_target {
            if let Some((k, _)) = t.split_once('=') {
                if matches!(
                    k.trim(),
                    "bearer_token_env_var" | "http_headers" | "env_http_headers"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn wrap_json_mcp_file(
    path: &Path,
    label_prefix: &str,
    workspace: &Path,
    kernel_bin: &Path,
    portable: bool,
    force_dot_workspace: bool,
    write: bool,
    report: &mut WrapMcpReport,
) -> Result<(), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let mut root: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))?;
    let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) else {
        return Ok(());
    };

    let mut changed = false;
    for (name, cfg) in servers.iter_mut() {
        let Some(obj) = cfg.as_object_mut() else {
            continue;
        };
        if let Some(cmd) = obj
            .get("command")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .map(str::to_string)
        {
            if cmd.is_empty() {
                continue;
            }
            let args: Vec<String> = obj
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let env_obj = obj.get("env").and_then(|v| v.as_object());
            let (already, _) = unwrap_proxy_command(&cmd, &args, env_obj);
            let label = format!("{label_prefix}::{name}");
            if already {
                report.already_wrapped.push(label);
                continue;
            }
            let (new_cmd, new_args) = build_wrapped_proxy_args(
                workspace,
                kernel_bin,
                portable,
                force_dot_workspace,
                &cmd,
                &args,
            )?;
            obj.insert("command".to_string(), json!(new_cmd));
            obj.insert("args".to_string(), json!(new_args));
            report.wrapped.push(label);
            changed = true;
        } else if let Some(url) = obj
            .get("url")
            .or_else(|| obj.get("httpUrl"))
            .or_else(|| obj.get("serverUrl"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .map(str::to_string)
        {
            let label = format!("{label_prefix}::{name}");
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                continue;
            }
            if obj.contains_key("oauth") || obj.contains_key("auth") {
                report.skipped_http.push(format!(
                    "{label} (uses OAuth/auth config; wrap manually with 'agents-lean proxy-http')"
                ));
                continue;
            }
            // Move HTTP headers into env JSON so credentials never appear in `ps` argv
            if let Some(hdr_val) = obj.remove("headers") {
                if let Some(hobj) = hdr_val.as_object() {
                    let mut str_hdrs = serde_json::Map::new();
                    for (k, v) in hobj {
                        if let Some(sv) = v.as_str() {
                            str_hdrs.insert(k.clone(), json!(sv));
                        }
                    }
                    if !str_hdrs.is_empty() {
                        let serialized = serde_json::to_string(&Value::Object(str_hdrs))
                            .map_err(|e| e.to_string())?;
                        let env_entry = obj.entry("env".to_string()).or_insert_with(|| json!({}));
                        if let Some(env_map) = env_entry.as_object_mut() {
                            env_map.insert(
                                "AGENT_GUARD_UPSTREAM_HEADERS_JSON".to_string(),
                                json!(serialized),
                            );
                        }
                    }
                }
            }
            obj.remove("url");
            obj.remove("httpUrl");
            obj.remove("serverUrl");
            if obj.contains_key("type") {
                obj.insert("type".to_string(), json!("stdio"));
            }
            let (new_cmd, new_args) = build_wrapped_http_proxy_args(
                workspace,
                kernel_bin,
                portable,
                force_dot_workspace,
                &url,
            )?;
            obj.insert("command".to_string(), json!(new_cmd));
            obj.insert("args".to_string(), json!(new_args));
            report.wrapped.push(format!("{label} (HTTP->stdio bridge)"));
            changed = true;
        }
    }

    if changed {
        if write {
            let pretty = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
            std::fs::write(path, format!("{pretty}\n"))
                .map_err(|e| format!("failed writing '{}': {e}", path.display()))?;
        }
        report.modified_files.push(path.to_path_buf());
    }
    Ok(())
}

fn wrap_codex_toml_file(
    codex_path: &Path,
    label_prefix: &str,
    workspace: &Path,
    kernel_bin: &Path,
    portable: bool,
    force_dot_workspace: bool,
    write: bool,
    report: &mut WrapMcpReport,
) -> Result<(), String> {
    let raw = std::fs::read_to_string(codex_path)
        .map_err(|e| format!("failed reading '{}': {e}", codex_path.display()))?;
    let discovered = scan_codex_toml_mcp_servers(codex_path, force_dot_workspace);
    let mut to_wrap: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for srv in discovered {
        let label = format!("{label_prefix}::{}", srv.server_name);
        if srv.already_wrapped {
            report.already_wrapped.push(label);
            continue;
        }
        match srv.transport {
            McpTransport::Stdio(real_cmd) => {
                if !real_cmd.is_empty() {
                    let (new_cmd, new_args) = build_wrapped_proxy_args(
                        workspace,
                        kernel_bin,
                        portable,
                        force_dot_workspace,
                        &real_cmd[0],
                        &real_cmd[1..],
                    )?;
                    to_wrap.insert(srv.server_name, (new_cmd, new_args));
                    report.wrapped.push(label);
                }
            }
            McpTransport::Http { url, .. } => {
                if codex_http_has_native_auth(&raw, &srv.server_name) {
                    report.skipped_http.push(format!(
                        "{label} (uses Codex native auth; wrap manually with 'agents-lean proxy --upstream-url ...' or 'proxy-http')"
                    ));
                } else {
                    let (new_cmd, new_args) = build_wrapped_http_proxy_args(
                        workspace,
                        kernel_bin,
                        portable,
                        force_dot_workspace,
                        &url,
                    )?;
                    to_wrap.insert(srv.server_name, (new_cmd, new_args));
                    report.wrapped.push(format!("{label} (HTTP->stdio bridge)"));
                }
            }
        }
    }
    if !to_wrap.is_empty() {
        let rewritten = rewrite_codex_toml_mcp_servers(&raw, &to_wrap);
        if write {
            std::fs::write(codex_path, rewritten)
                .map_err(|e| format!("failed writing '{}': {e}", codex_path.display()))?;
        }
        report.modified_files.push(codex_path.to_path_buf());
    }
    Ok(())
}

/// Safely and idempotently wraps unwrapped stdio MCP servers in project configs (`.mcp.json`,
/// `.cursor/mcp.json`, `.gemini/settings.json`, `.codex/config.toml`), and — only when
/// `include_user` is true — user-scope configs (`~/.claude.json`, `~/.cursor/mcp.json`,
/// `~/.gemini/settings.json`, `~/.codex/config.toml`) using `--workspace .`.
pub fn wrap_workspace_mcp_configs(
    workspace: &Path,
    kernel_bin: &Path,
    portable: bool,
    write: bool,
    include_user: bool,
) -> Result<WrapMcpReport, String> {
    let mut report = WrapMcpReport::default();

    for rel in [".mcp.json", ".cursor/mcp.json", ".gemini/settings.json"] {
        let path = workspace.join(rel);
        if path.exists() {
            wrap_json_mcp_file(
                &path,
                rel,
                workspace,
                kernel_bin,
                portable,
                false,
                write,
                &mut report,
            )?;
        }
    }
    let codex_path = workspace.join(".codex").join("config.toml");
    if codex_path.exists() {
        wrap_codex_toml_file(
            &codex_path,
            ".codex/config.toml",
            workspace,
            kernel_bin,
            portable,
            false,
            write,
            &mut report,
        )?;
    }

    if include_user {
        if let Some(home) = user_home_dir() {
            let same_path = |a: &Path, b: &Path| -> bool {
                if a == b {
                    return true;
                }
                matches!(
                    (std::fs::canonicalize(a), std::fs::canonicalize(b)),
                    (Ok(pa), Ok(pb)) if pa == pb
                )
            };
            let claude_json = home.join(".claude.json");
            if claude_json.exists() {
                wrap_json_mcp_file(
                    &claude_json,
                    "~/.claude.json",
                    workspace,
                    kernel_bin,
                    portable,
                    true,
                    write,
                    &mut report,
                )?;
            }
            for rel in [".cursor/mcp.json", ".gemini/settings.json"] {
                let p = home.join(rel);
                if p.exists() && !same_path(&p, &workspace.join(rel)) {
                    let lbl = format!("~/{rel}");
                    wrap_json_mcp_file(
                        &p,
                        &lbl,
                        workspace,
                        kernel_bin,
                        portable,
                        true,
                        write,
                        &mut report,
                    )?;
                }
            }
            let ucodex = home.join(".codex").join("config.toml");
            if ucodex.exists() && !same_path(&ucodex, &workspace.join(".codex").join("config.toml"))
            {
                wrap_codex_toml_file(
                    &ucodex,
                    "~/.codex/config.toml",
                    workspace,
                    kernel_bin,
                    portable,
                    true,
                    write,
                    &mut report,
                )?;
            }
        }
    }

    Ok(report)
}

fn rewrite_codex_toml_mcp_servers(
    raw: &str,
    replacements: &BTreeMap<String, (String, Vec<String>)>,
) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut cur_server: Option<String> = None;
    let mut wrote_args_in_section = false;

    let flush_missing_args = |cur: &Option<String>,
                              wrote_args: &mut bool,
                              out: &mut Vec<String>| {
        if let Some(sname) = cur {
            if !*wrote_args {
                if let Some((_, new_args)) = replacements.get(sname) {
                    let args_json = serde_json::to_string(new_args).unwrap_or_else(|_| "[]".into());
                    out.push(format!("args = {args_json}"));
                }
            }
        }
        *wrote_args = false;
    };

    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            flush_missing_args(&cur_server, &mut wrote_args_in_section, &mut out);
            let hdr = &t[1..t.len() - 1].trim();
            if let Some(rest) = hdr.strip_prefix("mcp_servers.") {
                if !rest.contains('.') {
                    let sname = rest.trim_matches('"').trim_matches('\'').to_string();
                    cur_server = if replacements.contains_key(&sname) {
                        Some(sname)
                    } else {
                        None
                    };
                    out.push(line.to_string());
                    continue;
                }
            }
            cur_server = None;
            out.push(line.to_string());
            continue;
        }
        if let Some(ref sname) = cur_server {
            if !t.starts_with('#') {
                if let Some((k, _)) = t.split_once('=') {
                    let key = k.trim();
                    if let Some((new_cmd, new_args)) = replacements.get(sname) {
                        if key == "command" {
                            let cmd_json = serde_json::to_string(new_cmd)
                                .unwrap_or_else(|_| "\"agents-lean\"".into());
                            out.push(format!("command = {cmd_json}"));
                            continue;
                        }
                        if key == "args" {
                            let args_json =
                                serde_json::to_string(new_args).unwrap_or_else(|_| "[]".into());
                            out.push(format!("args = {args_json}"));
                            wrote_args_in_section = true;
                            continue;
                        }
                        if key == "url" {
                            let cmd_json = serde_json::to_string(new_cmd)
                                .unwrap_or_else(|_| "\"agents-lean\"".into());
                            let args_json =
                                serde_json::to_string(new_args).unwrap_or_else(|_| "[]".into());
                            out.push(format!("command = {cmd_json}"));
                            out.push(format!("args = {args_json}"));
                            wrote_args_in_section = true;
                            continue;
                        }
                    }
                }
            }
        }
        out.push(line.to_string());
    }
    flush_missing_args(&cur_server, &mut wrote_args_in_section, &mut out);
    let mut joined = out.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

#[cfg(test)]
pub(crate) static USER_MCP_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

    #[test]
    fn discovers_and_idempotently_wraps_json_and_codex_toml_mcp_configs() {
        let dir = std::env::temp_dir().join(format!("ag-wrap-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".codex")).unwrap();

        std::fs::write(
            dir.join(".mcp.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "chrome": {
                        "command": "npx",
                        "args": ["-y", "chrome-devtools-mcp@latest"]
                    },
                    "remote_saas": {
                        "type": "http",
                        "url": "https://mcp.example.com/mcp",
                        "headers": { "Authorization": "Bearer secret-123" }
                    },
                    "oauth_saas": {
                        "url": "https://oauth.example.com/mcp",
                        "oauth": { "clientId": "abc" }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        std::fs::write(
            dir.join(".codex/config.toml"),
            "[features]\ncodex_hooks = true\n\n[mcp_servers.playwright]\ncommand = \"npx\"\nargs = [\"-y\", \"@playwright/mcp@latest\"]\n\n[mcp_servers.remote_open]\nurl = \"https://docs.example.com/mcp\"\n\n[mcp_servers.remote_auth]\nurl = \"https://auth.example.com/mcp\"\nbearer_token_env_var = \"MY_TOKEN\"\n",
        )
        .unwrap();

        let found = discover_workspace_mcp_configs(&dir);
        assert_eq!(found.len(), 6);
        assert!(
            found
                .iter()
                .any(|s| s.server_name == "chrome" && !s.already_wrapped)
        );
        assert!(
            found
                .iter()
                .any(|s| s.server_name == "playwright" && !s.already_wrapped)
        );

        // Wrap idempotently (portable mode)
        let rep1 = wrap_workspace_mcp_configs(&dir, Path::new("/k"), true, true, false).unwrap();
        assert_eq!(rep1.wrapped.len(), 4); // chrome + remote_saas + playwright + remote_open
        assert_eq!(rep1.skipped_http.len(), 2); // oauth_saas + remote_auth

        // Verify HTTP JSON secret header moved into env (never in args!) and type -> stdio
        let mcp_after: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(".mcp.json")).unwrap()).unwrap();
        let rs = &mcp_after["mcpServers"]["remote_saas"];
        assert_eq!(rs["type"], "stdio");
        assert!(rs.get("url").is_none());
        assert!(rs.get("headers").is_none());
        let rs_args = serde_json::to_string(&rs["args"]).unwrap();
        assert!(!rs_args.contains("secret-123"));
        assert!(
            rs["env"]["AGENT_GUARD_UPSTREAM_HEADERS_JSON"]
                .as_str()
                .unwrap()
                .contains("secret-123")
        );

        // Verify Codex TOML wrapped remote_open but left remote_auth untouched
        let codex_after = std::fs::read_to_string(dir.join(".codex/config.toml")).unwrap();
        assert!(codex_after.contains("\"--upstream-url\",\"https://docs.example.com/mcp\""));
        assert!(codex_after.contains("bearer_token_env_var = \"MY_TOKEN\""));

        // Re-discovering wrapped configs unwraps to the REAL inner commands & HTTP URL + headers!
        let found2 = discover_workspace_mcp_configs(&dir);
        let chrome = found2.iter().find(|s| s.server_name == "chrome").unwrap();
        assert!(chrome.already_wrapped);
        assert_eq!(
            chrome.transport,
            McpTransport::Stdio(vec![
                "npx".into(),
                "-y".into(),
                "chrome-devtools-mcp@latest".into()
            ])
        );
        let rs_found = found2
            .iter()
            .find(|s| s.server_name == "remote_saas")
            .unwrap();
        assert!(rs_found.already_wrapped);
        assert_eq!(
            rs_found.transport,
            McpTransport::Http {
                url: "https://mcp.example.com/mcp".into(),
                headers: vec![("Authorization".into(), "Bearer secret-123".into())],
            }
        );
        let pw = found2
            .iter()
            .find(|s| s.server_name == "playwright")
            .unwrap();
        assert!(pw.already_wrapped);
        assert_eq!(
            pw.transport,
            McpTransport::Stdio(vec![
                "npx".into(),
                "-y".into(),
                "@playwright/mcp@latest".into()
            ])
        );
        let ro = found2
            .iter()
            .find(|s| s.server_name == "remote_open")
            .unwrap();
        assert!(ro.already_wrapped);
        assert_eq!(
            ro.transport,
            McpTransport::Http {
                url: "https://docs.example.com/mcp".into(),
                headers: Vec::new(),
            }
        );

        // Second wrap call is a 100% no-op (never double-wraps!)
        let rep2 = wrap_workspace_mcp_configs(&dir, Path::new("/k"), true, true, false).unwrap();
        assert!(rep2.wrapped.is_empty());
        assert_eq!(rep2.already_wrapped.len(), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_and_wraps_user_scope_mcp_with_dot_workspace() {
        let _guard = USER_MCP_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!("ag-user-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("repo");
        let fake_home = base.join("home");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(fake_home.join(".codex")).unwrap();

        std::fs::write(
            fake_home.join(".claude.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "chrome": {"command": "npx", "args": ["-y", "chrome-devtools-mcp@latest"]}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            fake_home.join(".codex/config.toml"),
            "[mcp_servers.slack]\ncommand = \"npx\"\nargs = [\"-y\", \"@slack/mcp\"]\n",
        )
        .unwrap();

        unsafe {
            std::env::set_var("AGENT_GUARD_NO_USER_MCP", "0");
            std::env::set_var("AGENT_GUARD_USER_HOME", &fake_home);
        }

        let ufound = discover_user_mcp_configs(&ws);
        assert_eq!(ufound.len(), 2);
        assert!(ufound.iter().all(|s| s.is_user_scope));

        // Project-only wrap must NOT modify user configs
        let r0 = wrap_workspace_mcp_configs(&ws, Path::new("/k"), false, true, false).unwrap();
        assert!(r0.wrapped.is_empty());

        // User-scope wrap uses `--workspace .` even in non-portable mode (never hardcodes repo path!)
        let r1 = wrap_workspace_mcp_configs(&ws, Path::new("/k"), false, true, true).unwrap();
        assert_eq!(r1.wrapped.len(), 2);
        let claude_after: Value =
            serde_json::from_str(&std::fs::read_to_string(fake_home.join(".claude.json")).unwrap())
                .unwrap();
        let c_args = claude_after["mcpServers"]["chrome"]["args"]
            .as_array()
            .unwrap();
        let ws_pos = c_args.iter().position(|x| x == "--workspace").unwrap();
        assert_eq!(c_args[ws_pos + 1], ".");

        let codex_after = std::fs::read_to_string(fake_home.join(".codex/config.toml")).unwrap();
        assert!(codex_after.contains("\"--workspace\",\".\""));

        // Second wrap is idempotent
        let r2 = wrap_workspace_mcp_configs(&ws, Path::new("/k"), false, true, true).unwrap();
        assert!(r2.wrapped.is_empty());
        assert_eq!(r2.already_wrapped.len(), 2);

        unsafe {
            std::env::remove_var("AGENT_GUARD_USER_HOME");
            std::env::remove_var("AGENT_GUARD_NO_USER_MCP");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
