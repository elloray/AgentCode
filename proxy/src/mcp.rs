use crate::adapters::extract_mcp_jsonrpc_response;
use crate::kernel_client::KernelClient;
use crate::protocol;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

/// Persistent warm Lean 4 kernel shared across `proxy` / `proxy-http` tool calls (eliminates
/// per-call process spawn overhead and self-heals automatically if the kernel pipe breaks).
pub(crate) struct WarmProtocolKernel {
    kernel_bin: PathBuf,
    inner: Mutex<Option<KernelClient>>,
}

impl WarmProtocolKernel {
    pub fn new(kernel_bin: PathBuf) -> Self {
        Self {
            kernel_bin,
            inner: Mutex::new(None),
        }
    }

    pub fn with_kernel<F, T>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&mut KernelClient) -> Result<T, String>,
    {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "warm Lean 4 kernel mutex poisoned".to_string())?;
        if guard.is_none() {
            *guard = Some(KernelClient::spawn_raw(&self.kernel_bin)?);
        }
        match f(guard.as_mut().unwrap()) {
            Ok(v) => Ok(v),
            Err(first_err) => {
                // Self-heal once in case the warm kernel child exited or pipe closed
                *guard = None;
                let mut fresh = KernelClient::spawn_raw(&self.kernel_bin)
                    .map_err(|_| first_err.clone())?;
                let retry = f(&mut fresh);
                if retry.is_ok() {
                    *guard = Some(fresh);
                }
                retry
            }
        }
    }
}

/// Appends the Lean 4 anti-compaction `context_anchor` as a compact text block inside a
/// successful MCP `tools/call` `result.content` array (preserving `structuredContent` verbatim).
pub(crate) fn append_context_anchor_to_mcp_result(msg: &mut Value, anchor: &str) -> bool {
    if anchor.trim().is_empty() {
        return false;
    }
    let Some(res) = msg.get_mut("result").and_then(|r| r.as_object_mut()) else {
        return false;
    };
    if res.get("isError").and_then(|v| v.as_bool()) == Some(true) {
        return false;
    }
    if let Some(content) = res.get_mut("content").and_then(|c| c.as_array_mut()) {
        content.push(json!({"type": "text", "text": anchor}));
        return true;
    }
    false
}

/// Optional Universal Protocol Engine context for bidirectional MCP interception:
/// - Upstream `tools/call` requests run `protocol::pre_check` (O(1) Lean `FastState`).
/// - Downstream JSON-RPC responses run `protocol::post_commit` BEFORE forwarding to client,
///   guaranteeing zero race conditions when extracting return values (e.g. `new_page` -> `pageId`).
#[derive(Debug, Clone)]
pub struct ProtocolMcpContext {
    pub workspace: PathBuf,
    pub kernel_bin: PathBuf,
    pub agents_md: Option<PathBuf>,
    pub session: Option<String>,
    pub observe: bool,
    pub agent_id: Option<String>,
    pub wait_approval_secs: Option<u64>,
    pub os_sandbox: bool,
}

pub fn virtual_guard_tool_defs_pub() -> Vec<Value> {
    virtual_guard_tool_defs()
}

fn virtual_guard_tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "guard_status",
            "description": "Read-only Agents.lean introspection tool: inspect your current Lean 4 protocol state summary, active prerequisites, pending checks, and tracked files without modifying state.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "guard_checklist",
            "description": "Read-only Agents.lean introspection tool: inspect a structured per-rule checklist of every active formal rule and its current Lean 4 FastState before planning risky actions.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
    ]
}

fn handle_virtual_guard_tool(id: &Value, tool_name: &str, pctx: &ProtocolMcpContext) -> Value {
    let res = if tool_name == "guard_checklist" {
        protocol::checklist_summary(
            &pctx.workspace,
            &pctx.kernel_bin,
            pctx.agents_md.as_deref(),
            pctx.session.as_deref(),
        )
    } else {
        protocol::status_summary(
            &pctx.workspace,
            &pctx.kernel_bin,
            pctx.agents_md.as_deref(),
            pctx.session.as_deref(),
        )
    };
    match res {
        Ok(val) => {
            let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "isError": false,
                    "content": [{"type": "text", "text": pretty}],
                    "structuredContent": val
                }
            })
        }
        Err(e) => build_mcp_deny_response(
            id,
            tool_name,
            "guardIntrospectionError",
            "fail_closed_runtime",
            &e,
            None,
            "Verify AGENTS.md syntax via 'agents-lean check'.",
        ),
    }
}

#[derive(Debug, Clone)]
struct PendingMcpCall {
    tool_name: String,
    arguments: Value,
    tool_use_id: String,
}

fn jsonrpc_id_key(id: &Value) -> Option<String> {
    match id {
        Value::Null => None,
        Value::String(s) => Some(format!("s:{s}")),
        Value::Number(n) => Some(format!("n:{n}")),
        other => Some(other.to_string()),
    }
}

/// Bidirectional transparent MCP JSON-RPC 2.0 stdio proxy powered exclusively by
/// the Lean 4 Universal Protocol kernel (`pre_check` on requests + `post_commit` on responses
/// before forwarding, passive `tools/list` discovery, `context_anchor` injection, and crash
/// `pending` reservation auto-release).
pub fn run_mcp_proxy(
    workspace_root: &Path,
    upstream_cmd: &[String],
    proto_ctx: ProtocolMcpContext,
) -> Result<(), String> {
    if upstream_cmd.is_empty() {
        return Err("upstream MCP server command cannot be empty".to_string());
    }

    let proto_ctx = Some(proto_ctx);
    let use_sandbox = proto_ctx.as_ref().map(|c| c.os_sandbox).unwrap_or(false);
    let mut upstream = if use_sandbox {
        let pctx = proto_ctx.as_ref().unwrap();
        let protected_paths: Vec<Vec<String>> = protocol::load_spec(
            &pctx.workspace,
            pctx.agents_md.as_deref(),
        )
        .ok()
        .flatten()
        .map(|s| protocol::extract_denied_write_paths(&s))
        .unwrap_or_default();
        let proto_st = protocol::status_summary(
            &pctx.workspace,
            &pctx.kernel_bin,
            pctx.agents_md.as_deref(),
            pctx.session.as_deref(),
        )
        .ok();
        let sb_pol = crate::os_sandbox::derive_policy_from_lean_state(
            &pctx.workspace,
            proto_st.as_ref(),
            &protected_paths,
        );
        eprintln!(
            "[agents.lean MCP OS-Sandbox] backend={} | {} | denied_writes={} | network={}",
            crate::os_sandbox::backend_name(),
            sb_pol.reason_summary,
            sb_pol.denied_write_paths.len(),
            if sb_pol.allow_network { "allow" } else { "BLOCKED" }
        );
        crate::os_sandbox::spawn_command_sandboxed(upstream_cmd, workspace_root, &sb_pol)?
    } else {
        Command::new(&upstream_cmd[0])
            .args(&upstream_cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed to spawn upstream MCP server '{}': {e}", upstream_cmd[0]))?
    };

    let mut up_stdin = upstream
        .stdin
        .take()
        .ok_or_else(|| "upstream stdin unavailable".to_string())?;
    let up_stdout = upstream
        .stdout
        .take()
        .ok_or_else(|| "upstream stdout unavailable".to_string())?;

    let client_stdout = Arc::new(Mutex::new(std::io::stdout()));
    let client_stdout_bg = Arc::clone(&client_stdout);
    let pending_calls: Arc<Mutex<HashMap<String, PendingMcpCall>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let pending_bg = Arc::clone(&pending_calls);
    let list_req_ids: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let list_req_bg = Arc::clone(&list_req_ids);
    let proto_bg = proto_ctx.clone();
    let warm_kernel: Option<Arc<WarmProtocolKernel>> = proto_ctx
        .as_ref()
        .map(|p| Arc::new(WarmProtocolKernel::new(p.kernel_bin.clone())));
    let warm_bg = warm_kernel.clone();

    // Background forwarder: upstream stdout -> Virtual Tool Injection / Warm Protocol Post-Commit + Context Anchor -> client stdout
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(up_stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let mut out_line: Option<String> = None;
                    if let Some(pctx) = proto_bg.as_ref() {
                        if let Ok(mut msg) = serde_json::from_str::<Value>(line.trim()) {
                            if let Some(id_key) = msg.get("id").and_then(jsonrpc_id_key) {
                                // 1. Inject read-only `guard_status` & `guard_checklist` into `tools/list`
                                let was_list = list_req_bg
                                    .lock()
                                    .ok()
                                    .map(|mut set| set.remove(&id_key))
                                    .unwrap_or(false);
                                if was_list {
                                    if let Some(tools) = msg
                                        .get_mut("result")
                                        .and_then(|r| r.get_mut("tools"))
                                        .and_then(|t| t.as_array_mut())
                                    {
                                        let warns = crate::tool_discovery::record_and_check_mcp_tools(
                                            &pctx.workspace,
                                            &pctx.kernel_bin,
                                            pctx.agents_md.as_deref(),
                                            "mcp:stdio",
                                            tools,
                                        );
                                        for w in warns {
                                            eprintln!("[agents.lean WARNING] {w}");
                                        }
                                        for vdef in virtual_guard_tool_defs() {
                                            let vname = vdef["name"].as_str().unwrap_or("");
                                            if !tools.iter().any(|t| t["name"].as_str() == Some(vname)) {
                                                tools.push(vdef);
                                            }
                                        }
                                        if let Ok(mut s) = serde_json::to_string(&msg) {
                                            s.push('\n');
                                            out_line = Some(s);
                                        }
                                    }
                                }

                                // 2. Race-free Warm Protocol Post-Commit + Context Anchor injection on `tools/call` responses
                                let matched = pending_bg
                                    .lock()
                                    .ok()
                                    .and_then(|mut map| map.remove(&id_key));
                                if let Some(pending) = matched {
                                    let (ok, resp_val) = extract_mcp_jsonrpc_response(&msg);
                                    let commit_payload = if ok {
                                        resp_val
                                    } else {
                                        Some(json!({"isError": true, "raw": resp_val}))
                                    };
                                    let commit_res = match (
                                        protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref()),
                                        warm_bg.as_ref(),
                                    ) {
                                        (Ok(Some(spec)), Some(wk)) => wk.with_kernel(|k| {
                                            protocol::post_commit_with_kernel_ex(
                                                k,
                                                &pctx.workspace,
                                                &spec,
                                                pctx.session.as_deref(),
                                                &pending.tool_name,
                                                &pending.arguments,
                                                commit_payload.as_ref(),
                                                protocol::CallContext {
                                                    tool_use_id: Some(&pending.tool_use_id),
                                                    cwd: None,
                                                    agent_id: pctx.agent_id.as_deref(),
                                                    wait_approval_secs: None,
                                                    now_ts: None,
                                                    observe_mode: false,
                                                },
                                            )
                                        }),
                                        (Ok(None), _) => Ok(None),
                                        (Err(e), _) => Err(e),
                                        (_, None) => Ok(None),
                                    };
                                    match commit_res {
                                        Ok(Some(outcome)) => {
                                            if let Some(anchor) = outcome.context_anchor.as_deref() {
                                                if append_context_anchor_to_mcp_result(&mut msg, anchor) {
                                                    if let Ok(mut s) = serde_json::to_string(&msg) {
                                                        s.push('\n');
                                                        out_line = Some(s);
                                                    }
                                                }
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            eprintln!("[agents.lean MCP] protocol post-commit warning: {e}");
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Ok(mut out) = client_stdout_bg.lock() {
                        let bytes = out_line.as_deref().unwrap_or(&line).as_bytes();
                        let _ = out.write_all(bytes);
                        let _ = out.flush();
                    }
                }
                Err(_) => break,
            }
        }

        // Release any unfulfilled in-flight pending reservations if upstream crashed or closed early!
        if let (Some(pctx), Some(wk)) = (proto_bg.as_ref(), warm_bg.as_ref()) {
            let dangling: Vec<PendingMcpCall> = pending_bg
                .lock()
                .ok()
                .map(|mut map| map.drain().map(|(_, v)| v).collect())
                .unwrap_or_default();
            if !dangling.is_empty() {
                if let Ok(Some(spec)) = protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref()) {
                    for p in dangling {
                        let _ = wk.with_kernel(|k| {
                            protocol::release_pending_with_kernel(
                                k,
                                &pctx.workspace,
                                &spec,
                                pctx.session.as_deref(),
                                &p.tool_use_id,
                                pctx.agent_id.as_deref(),
                            )
                        });
                    }
                }
            }
        }
    });

    // Main loop: client stdin -> Protocol Pre-Check + Legacy Gate -> upstream stdin
    let client_stdin = std::io::stdin();
    let mut reader = BufReader::new(client_stdin.lock());
    let mut line = String::new();
    let mut call_counter: u64 = 0;

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading MCP client stdin: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_json_line(&client_stdout, &err_resp)?;
                continue;
            }
        };

        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        if method == "tools/list" && proto_ctx.is_some() {
            if let Some(id_key) = msg.get("id").and_then(jsonrpc_id_key) {
                if let Ok(mut set) = list_req_ids.lock() {
                    set.insert(id_key);
                }
            }
        }
        let is_tool_call = method == "tools/call";
        if !is_tool_call {
            up_stdin
                .write_all(line.as_bytes())
                .map_err(|e| format!("failed forwarding to upstream MCP: {e}"))?;
            up_stdin
                .flush()
                .map_err(|e| format!("failed flushing upstream MCP: {e}"))?;
            continue;
        }

        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("<missing>");
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // 0. Handle read-only Virtual MCP Introspection tools locally (never forward upstream!)
        if matches!(tool_name, "guard_status" | "guard_checklist") {
            if let Some(ref pctx) = proto_ctx {
                let vresp = handle_virtual_guard_tool(&id, tool_name, pctx);
                write_json_line(&client_stdout, &vresp)?;
                continue;
            }
        }

        call_counter += 1;
        let tool_use_id = format!("mcp-call-{call_counter}");

        // 1. Universal Protocol Pre-Check using persistent warm Lean 4 kernel (live hot-reload + native `mode: observe`)
        let mut protocol_active = false;
        if let (Some(pctx), Some(wk)) = (proto_ctx.as_ref(), warm_kernel.as_ref()) {
            match protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref()) {
                Ok(Some(spec)) => {
                    let is_obs = pctx.observe || spec.observe_mode;
                    match wk.with_kernel(|k| {
                        protocol::pre_check_with_kernel_ex(
                            k,
                            &pctx.workspace,
                            &spec,
                            pctx.session.as_deref(),
                            tool_name,
                            &arguments,
                            protocol::CallContext {
                                tool_use_id: Some(&tool_use_id),
                                cwd: None,
                                agent_id: pctx.agent_id.as_deref(),
                                wait_approval_secs: pctx.wait_approval_secs,
                                now_ts: None,
                                observe_mode: is_obs,
                            },
                        )
                    }) {
                        Ok(dec) => {
                            protocol_active = true;
                            if !dec.allow {
                                let ids: Vec<&str> = dec.violations.iter().map(|(i, _)| i.as_str()).collect();
                                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                                let reason = format!(
                                    "Protocol rule(s) [{}] not satisfied for '{tool_name}' (log #{}).",
                                    ids.join(", "),
                                    dec.seq
                                );
                                if is_obs && !dec.hard_deny {
                                    eprintln!(
                                        "[agents.lean OBSERVE MODE - WOULD BLOCK | tool={tool_name} | theorem=checkFast_eq_allowed] {reason}"
                                    );
                                } else {
                                    let deny_resp = build_mcp_deny_response(
                                        &id,
                                        tool_name,
                                        "protocolRuleViolated",
                                        "checkFast_eq_allowed",
                                        &reason,
                                        None,
                                        &hints.join("\n"),
                                    );
                                    write_json_line(&client_stdout, &deny_resp)?;
                                    continue;
                                }
                            }
                        }
                        Err(e) if !is_obs => {
                            let deny_resp = build_mcp_deny_response(
                                &id,
                                tool_name,
                                "protocolError",
                                "fail_closed_runtime",
                                &format!("Protocol check failed (fail-closed): {e}"),
                                None,
                                "Verify ```agent-protocol syntax via 'agents-lean check'.",
                            );
                            write_json_line(&client_stdout, &deny_resp)?;
                            continue;
                        }
                        Err(e) => eprintln!("[agents.lean OBSERVE MODE] protocol error: {e}"),
                    }
                }
                Ok(None) => {}
                Err(e) if !pctx.observe => {
                    let deny_resp = build_mcp_deny_response(
                        &id,
                        tool_name,
                        "protocolError",
                        "fail_closed_runtime",
                        &format!("Protocol check failed (fail-closed): {e}"),
                        None,
                        "Verify ```agent-protocol syntax via 'agents-lean check'.",
                    );
                    write_json_line(&client_stdout, &deny_resp)?;
                    continue;
                }
                Err(e) => eprintln!("[agents.lean OBSERVE MODE] protocol error: {e}"),
            }
        }

        // 2. Register pending call for race-free Post-Commit when upstream responds, then forward!
        let inserted_id_key = if protocol_active {
            if let Some(id_key) = jsonrpc_id_key(&id) {
                if let Ok(mut map) = pending_calls.lock() {
                    map.insert(
                        id_key.clone(),
                        PendingMcpCall {
                            tool_name: tool_name.to_string(),
                            arguments,
                            tool_use_id: tool_use_id.clone(),
                        },
                    );
                }
                Some(id_key)
            } else {
                None
            }
        } else {
            None
        };

        let fwd_res = up_stdin
            .write_all(line.as_bytes())
            .and_then(|_| up_stdin.flush());
        if let Err(e) = fwd_res {
            // Release reservation immediately if forwarding to upstream fails!
            if let Some(id_key) = inserted_id_key {
                if let Ok(mut map) = pending_calls.lock() {
                    map.remove(&id_key);
                }
            }
            if protocol_active {
                if let (Some(pctx), Some(wk)) = (proto_ctx.as_ref(), warm_kernel.as_ref()) {
                    if let Ok(Some(spec)) = protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref()) {
                        let _ = wk.with_kernel(|k| {
                            protocol::release_pending_with_kernel(
                                k,
                                &pctx.workspace,
                                &spec,
                                pctx.session.as_deref(),
                                &tool_use_id,
                                pctx.agent_id.as_deref(),
                            )
                        });
                    }
                }
            }
            return Err(format!("failed forwarding allowed tool call: {e}"));
        }
    }

    drop(up_stdin);
    let _ = reader_handle.join();
    let _ = upstream.wait();
    Ok(())
}

pub fn build_mcp_deny_response_pub(
    id: &Value,
    tool_name: &str,
    code: &str,
    theorem: &str,
    message: &str,
    needed_approval: Option<&str>,
    repair_hint: &str,
) -> Value {
    build_mcp_deny_response(id, tool_name, code, theorem, message, needed_approval, repair_hint)
}

fn build_mcp_deny_response(
    id: &Value,
    tool_name: &str,
    code: &str,
    theorem: &str,
    message: &str,
    needed_approval: Option<&str>,
    repair_hint: &str,
) -> Value {
    let structured = json!({
        "blockedBy": "Agents.lean",
        "tool": tool_name,
        "violationCode": code,
        "provenTheorem": theorem,
        "message": message,
        "neededApproval": needed_approval,
        "repairHint": repair_hint,
    });
    let text = format!(
        "[BLOCKED by Agents.lean | theorem={theorem} | code={code}]\n\
         Reason: {message}\n\
         Repair Hint: {repair_hint}{}",
        needed_approval
            .map(|t| format!("\nApprove once via: agents-lean signal approve tag={t}"))
            .unwrap_or_default()
    );

    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [
                {
                    "type": "text",
                    "text": text
                }
            ],
            "structuredContent": structured
        }
    })
}

fn write_json_line(out: &Arc<Mutex<std::io::Stdout>>, v: &Value) -> Result<(), String> {
    let mut s = serde_json::to_string(v).map_err(|e| format!("serialize error: {e}"))?;
    s.push('\n');
    let mut guard = out.lock().map_err(|_| "stdout mutex poisoned".to_string())?;
    guard
        .write_all(s.as_bytes())
        .map_err(|e| format!("stdout write error: {e}"))?;
    guard.flush().map_err(|e| format!("stdout flush error: {e}"))
}

/// Merges optional `AGENT_GUARD_UPSTREAM_HEADERS_JSON` env object headers with CLI `--header K:V`
/// overrides (case-insensitive key match; CLI wins).
pub(crate) fn merge_upstream_headers(
    env_json: Option<&str>,
    cli_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let upsert = |list: &mut Vec<(String, String)>, k: String, v: String| {
        if let Some(existing) = list.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
            existing.0 = k;
            existing.1 = v;
        } else {
            list.push((k, v));
        }
    };
    if let Some(raw) = env_json.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) {
            for (k, v) in map {
                if let Some(sv) = v.as_str() {
                    upsert(&mut out, k, sv.to_string());
                }
            }
        }
    }
    for (k, v) in cli_headers {
        upsert(&mut out, k.clone(), v.clone());
    }
    out
}

/// Zero-daemon stdio-to-Streamable-HTTP/SSE MCP bridge (`agents-lean proxy --upstream-url <URL>`).
///
/// Speaks standard JSON-RPC 2.0 over stdin/stdout to any MCP client (Claude Code, Codex CLI,
/// Cursor, Gemini CLI) while forwarding allowed requests via HTTP/HTTPS POST to a remote MCP
/// server — reusing the persistent `WarmProtocolKernel`, passive `tools/list` discovery, virtual
/// guard tools, `context_anchor` injection, and crash-safe `pending` release with ZERO daemon or
/// listening port.
pub fn run_stdio_to_http_mcp_proxy(
    upstream_url: &str,
    extra_headers: &[(String, String)],
    proto_ctx: ProtocolMcpContext,
) -> Result<(), String> {
    if !upstream_url.starts_with("http://") && !upstream_url.starts_with("https://") {
        return Err(format!(
            "invalid --upstream-url '{upstream_url}': must start with http:// or https://"
        ));
    }

    let env_hdrs = std::env::var("AGENT_GUARD_UPSTREAM_HEADERS_JSON").ok();
    let base_headers = merge_upstream_headers(env_hdrs.as_deref(), extra_headers);
    let warm_kernel = WarmProtocolKernel::new(proto_ctx.kernel_bin.clone());
    let client_stdout = Arc::new(Mutex::new(std::io::stdout()));
    let mut mcp_session_id: Option<String> = None;

    let build_headers = |sid: Option<&str>| -> Vec<(String, String)> {
        let mut h = base_headers.clone();
        if !h.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
            h.push(("Content-Type".into(), "application/json".into()));
        }
        if !h.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
            h.push(("Accept".into(), "application/json, text/event-stream".into()));
        }
        if let Some(s) = sid {
            if !h.iter().any(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id")) {
                h.push(("Mcp-Session-Id".into(), s.to_string()));
            }
        }
        h
    };

    let parse_rpc_resp = |resp: &crate::http_mcp::HttpResponse, want_id: &Value| -> Option<Value> {
        let is_sse = crate::http_mcp::header_value(&resp.headers, "content-type")
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);
        if is_sse {
            crate::http_mcp::extract_sse_jsonrpc_message(&resp.body, Some(want_id))
        } else {
            serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .or_else(|| crate::http_mcp::extract_sse_jsonrpc_message(&resp.body, Some(want_id)))
        }
    };

    let capture_sid = |resp: &crate::http_mcp::HttpResponse, slot: &mut Option<String>| {
        if let Some(sid) = crate::http_mcp::header_value(&resp.headers, "mcp-session-id") {
            let trimmed = sid.trim();
            if !trimmed.is_empty() {
                *slot = Some(trimmed.to_string());
            }
        }
    };

    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();
    let mut call_counter: u64 = 0;

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading MCP client stdin: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_json_line(&client_stdout, &err_resp)?;
                continue;
            }
        };

        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let has_id = msg.get("id").is_some() && !msg.get("id").unwrap().is_null();
        let id = msg.get("id").cloned().unwrap_or(Value::Null);

        if method == "tools/list" {
            let hdrs = build_headers(mcp_session_id.as_deref());
            match crate::http_mcp::post_jsonrpc_http(upstream_url, &hdrs, trimmed.as_bytes()) {
                Ok(resp) => {
                    capture_sid(&resp, &mut mcp_session_id);
                    if let Some(mut rpc_msg) = parse_rpc_resp(&resp, &id) {
                        if let Some(tools) = rpc_msg
                            .get_mut("result")
                            .and_then(|r| r.get_mut("tools"))
                            .and_then(|t| t.as_array_mut())
                        {
                            let warns = crate::tool_discovery::record_and_check_mcp_tools(
                                &proto_ctx.workspace,
                                &proto_ctx.kernel_bin,
                                proto_ctx.agents_md.as_deref(),
                                &format!("mcp:{upstream_url}"),
                                tools,
                            );
                            for w in warns {
                                eprintln!("[agents.lean WARNING] {w}");
                            }
                            for vdef in virtual_guard_tool_defs() {
                                let vname = vdef["name"].as_str().unwrap_or("");
                                if !tools.iter().any(|t| t["name"].as_str() == Some(vname)) {
                                    tools.push(vdef);
                                }
                            }
                        }
                        write_json_line(&client_stdout, &rpc_msg)?;
                    } else if has_id {
                        write_json_line(
                            &client_stdout,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32000,
                                    "message": format!("unparseable upstream tools/list response (HTTP {})", resp.status_code)
                                }
                            }),
                        )?;
                    }
                }
                Err(e) => {
                    if has_id {
                        write_json_line(
                            &client_stdout,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32000, "message": format!("upstream HTTP error: {e}") }
                            }),
                        )?;
                    }
                }
            }
            continue;
        }

        if method != "tools/call" {
            let hdrs = build_headers(mcp_session_id.as_deref());
            match crate::http_mcp::post_jsonrpc_http(upstream_url, &hdrs, trimmed.as_bytes()) {
                Ok(resp) => {
                    capture_sid(&resp, &mut mcp_session_id);
                    if !has_id && (resp.status_code == 202 || resp.status_code == 204 || resp.body.is_empty()) {
                        continue;
                    }
                    if let Some(rpc_msg) = parse_rpc_resp(&resp, &id) {
                        write_json_line(&client_stdout, &rpc_msg)?;
                    } else if has_id {
                        write_json_line(
                            &client_stdout,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32000,
                                    "message": format!("unparseable upstream MCP response (HTTP {})", resp.status_code)
                                }
                            }),
                        )?;
                    }
                }
                Err(e) => {
                    if has_id {
                        write_json_line(
                            &client_stdout,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32000, "message": format!("upstream HTTP error: {e}") }
                            }),
                        )?;
                    }
                }
            }
            continue;
        }

        // Handle `tools/call`
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("<missing>");
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        if matches!(tool_name, "guard_status" | "guard_checklist") {
            let vresp = handle_virtual_guard_tool(&id, tool_name, &proto_ctx);
            write_json_line(&client_stdout, &vresp)?;
            continue;
        }

        call_counter += 1;
        let tool_use_id = format!("http-stdio-mcp-{call_counter}");

        let mut protocol_active = false;
        let mut loaded_spec: Option<protocol::ProtocolSpec> = None;
        match protocol::load_spec(&proto_ctx.workspace, proto_ctx.agents_md.as_deref()) {
            Ok(Some(spec)) => {
                let eff_observe = proto_ctx.observe || spec.observe_mode;
                match warm_kernel.with_kernel(|k| {
                    protocol::pre_check_with_kernel_ex(
                        k,
                        &proto_ctx.workspace,
                        &spec,
                        proto_ctx.session.as_deref(),
                        tool_name,
                        &arguments,
                        protocol::CallContext {
                            tool_use_id: Some(&tool_use_id),
                            cwd: None,
                            agent_id: proto_ctx.agent_id.as_deref(),
                            wait_approval_secs: proto_ctx.wait_approval_secs,
                            now_ts: None,
                            observe_mode: eff_observe,
                        },
                    )
                }) {
                    Ok(dec) => {
                        protocol_active = true;
                        if !dec.allow {
                            let ids: Vec<&str> = dec.violations.iter().map(|(i, _)| i.as_str()).collect();
                            let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                            let reason = format!(
                                "Protocol rule(s) [{}] not satisfied for '{tool_name}' (log #{}).",
                                ids.join(", "),
                                dec.seq
                            );
                            if eff_observe && !dec.hard_deny {
                                eprintln!(
                                    "[agents.lean OBSERVE MODE - WOULD BLOCK | tool={tool_name} | theorem=checkFast_eq_allowed] {reason}"
                                );
                            } else {
                                let deny_resp = build_mcp_deny_response(
                                    &id,
                                    tool_name,
                                    "protocolRuleViolated",
                                    "checkFast_eq_allowed",
                                    &reason,
                                    None,
                                    &hints.join("\n"),
                                );
                                write_json_line(&client_stdout, &deny_resp)?;
                                continue;
                            }
                        }
                        loaded_spec = Some(spec);
                    }
                    Err(e) if !eff_observe => {
                        let deny_resp = build_mcp_deny_response(
                            &id,
                            tool_name,
                            "protocolError",
                            "fail_closed_runtime",
                            &format!("Protocol check failed (fail-closed): {e}"),
                            None,
                            "Verify ```agent-protocol syntax via 'agents-lean check'.",
                        );
                        write_json_line(&client_stdout, &deny_resp)?;
                        continue;
                    }
                    Err(e) => eprintln!("[agents.lean OBSERVE MODE] protocol error: {e}"),
                }
            }
            Ok(None) => {}
            Err(e) if !proto_ctx.observe => {
                let deny_resp = build_mcp_deny_response(
                    &id,
                    tool_name,
                    "protocolError",
                    "fail_closed_runtime",
                    &format!("Protocol check failed (fail-closed): {e}"),
                    None,
                    "Verify ```agent-protocol syntax via 'agents-lean check'.",
                );
                write_json_line(&client_stdout, &deny_resp)?;
                continue;
            }
            Err(e) => eprintln!("[agents.lean OBSERVE MODE] protocol error: {e}"),
        }

        let hdrs = build_headers(mcp_session_id.as_deref());
        let resp = match crate::http_mcp::post_jsonrpc_http(upstream_url, &hdrs, trimmed.as_bytes()) {
            Ok(r) => r,
            Err(e) => {
                if protocol_active {
                    if let Some(spec) = loaded_spec.as_ref() {
                        let _ = warm_kernel.with_kernel(|k| {
                            protocol::release_pending_with_kernel(
                                k,
                                &proto_ctx.workspace,
                                spec,
                                proto_ctx.session.as_deref(),
                                &tool_use_id,
                                proto_ctx.agent_id.as_deref(),
                            )
                        });
                    }
                }
                if has_id {
                    write_json_line(
                        &client_stdout,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": format!("upstream HTTP error: {e}") }
                        }),
                    )?;
                }
                continue;
            }
        };
        capture_sid(&resp, &mut mcp_session_id);

        let mut rpc_msg_opt = parse_rpc_resp(&resp, &id);
        if protocol_active {
            let commit_payload = if resp.status_code >= 200 && resp.status_code < 300 {
                if let Some(m) = rpc_msg_opt.as_ref() {
                    let (ok, resp_val) = extract_mcp_jsonrpc_response(m);
                    if ok {
                        resp_val
                    } else {
                        Some(json!({"isError": true, "raw": resp_val}))
                    }
                } else {
                    Some(json!({"isError": true, "reason": "unparseable upstream MCP response"}))
                }
            } else {
                Some(json!({"isError": true, "httpStatus": resp.status_code}))
            };

            if let Some(spec) = loaded_spec.as_ref() {
                match warm_kernel.with_kernel(|k| {
                    protocol::post_commit_with_kernel_ex(
                        k,
                        &proto_ctx.workspace,
                        spec,
                        proto_ctx.session.as_deref(),
                        tool_name,
                        &arguments,
                        commit_payload.as_ref(),
                        protocol::CallContext {
                            tool_use_id: Some(&tool_use_id),
                            cwd: None,
                            agent_id: proto_ctx.agent_id.as_deref(),
                            wait_approval_secs: None,
                            now_ts: None,
                            observe_mode: false,
                        },
                    )
                }) {
                    Ok(Some(outcome)) => {
                        if let (Some(anchor), Some(rpc_msg)) =
                            (outcome.context_anchor.as_deref(), rpc_msg_opt.as_mut())
                        {
                            append_context_anchor_to_mcp_result(rpc_msg, anchor);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("[agents.lean HTTP->stdio MCP] post-commit warning: {e}");
                    }
                }
            }
        }

        if let Some(rpc_msg) = rpc_msg_opt {
            write_json_line(&client_stdout, &rpc_msg)?;
        } else if has_id {
            write_json_line(
                &client_stdout,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32000,
                        "message": format!("unparseable upstream MCP response (HTTP {})", resp.status_code)
                    }
                }),
            )?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_env_json_headers_with_cli_overrides() {
        let env_json = r#"{"Authorization":"Bearer env-tok","X-Custom":"one"}"#;
        let cli = vec![
            ("authorization".to_string(), "Bearer cli-tok".to_string()),
            ("X-Trace".to_string(), "abc".to_string()),
        ];
        let merged = merge_upstream_headers(Some(env_json), &cli);
        assert_eq!(merged.len(), 3);
        assert!(merged.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer cli-tok"));
        assert!(merged.iter().any(|(k, v)| k == "X-Custom" && v == "one"));
        assert!(merged.iter().any(|(k, v)| k == "X-Trace" && v == "abc"));
    }
}
