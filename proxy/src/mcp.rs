use crate::adapters::extract_mcp_jsonrpc_response;
use crate::kernel_client::KernelClient;
use crate::protocol;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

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

    pub fn with_kernel<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut KernelClient) -> Result<T, String>,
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
            Err(err) => {
                // A failed post-check may already have persisted an outcome.
                // Reopen the kernel for the next request, never retry a transaction.
                *guard = None;
                Err(err)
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
    request_id: Value,
    session: String,
    tool_name: String,
    arguments: Value,
    tool_use_id: String,
}

fn jsonrpc_id_key(id: &Value) -> Option<String> {
    match id {
        Value::Null => None,
        Value::String(s) => Some(format!("s:{s}")),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(format!("n:{n}")),
        _ => None,
    }
}

const INTERNAL_ID: &str = "agents-lean:inventory:";
type InventoryResponse = Arc<Mutex<Option<(String, mpsc::Sender<Value>)>>>;

fn reserved_id(msg: &Value) -> bool {
    msg["id"]
        .as_str()
        .is_some_and(|s| s.starts_with(INTERNAL_ID))
}

/// A real, separately checked tools/call. No caller-supplied ID or page list
/// can stand in for the adapter's inventory. Release the kernel while waiting.
pub(crate) fn guard_inventory(
    pctx: &ProtocolMcpContext,
    wk: &WarmProtocolKernel,
    session: &str,
    parent_id: &str,
    name: &str,
    args: &Value,
    send: impl FnOnce(Value) -> Result<Value, String>,
) -> Result<(), String> {
    let (tool, arguments) = match name {
        "new_page" => ("list_pages", json!({})),
        "browser_tabs"
            if args["action"].as_str().is_some_and(|a| {
                matches!(a.to_ascii_lowercase().as_str(), "new" | "create" | "open")
            }) =>
        {
            ("browser_tabs", json!({"action":"list"}))
        }
        "browser_new_tab" => ("browser_tabs", json!({"action":"list"})),
        _ => return Ok(()),
    };
    let use_id = format!("inventory-{parent_id}");
    let id = format!("{INTERNAL_ID}{parent_id}");
    let ctx = || protocol::CallContext {
        channel: protocol::Channel::Mcp,
        tool_use_id: Some(&use_id),
        cwd: None,
        agent_id: pctx.agent_id.as_deref(),
        wait_approval_secs: pctx.wait_approval_secs,
        now_ts: None,
        observe_mode: false,
    };
    let spec = || {
        protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref())?
            .ok_or_else(|| "Missing browser protocol".to_string())
    };
    let pre = wk.with_kernel(|k| {
        protocol::pre_check_with_kernel_ex(
            k,
            &pctx.workspace,
            &spec()?,
            Some(session),
            tool,
            &arguments,
            ctx(),
        )
    })?;
    if !pre.allow {
        return Err(format!(
            "Inventory {tool} blocked at check #{}: {:?}",
            pre.seq, pre.violations
        ));
    }
    let reply = send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
        "params":{"name":tool,"arguments":arguments}}))
    .map_err(|why| format!("{tool} ({use_id}) pending: {why}"))?;
    if reply["id"] != id || reply["jsonrpc"] != "2.0" || reply.get("method").is_some() {
        return Err(format!("Unmatched inventory response ({use_id})"));
    }
    let (_, response) = extract_mcp_jsonrpc_response(&reply);
    let post = wk.with_kernel(|k| {
        protocol::post_commit_with_kernel_ex(
            k,
            &pctx.workspace,
            &spec()?,
            Some(session),
            tool,
            &arguments,
            response.as_ref(),
            ctx(),
        )
    })?;
    if !post.is_some_and(|out| out.ok) {
        return Err(format!("No successful {tool} inventory ({use_id})"));
    }
    Ok(())
}

/// Only MCP lifecycle, discovery and tools/call go through this proxy. Reject
/// raw batches and uncorrelated executions before any upstream dispatch.
pub(crate) fn rpc_problem(msg: &Value) -> Option<Value> {
    let method = msg["method"].as_str().unwrap_or("");
    let allowed = matches!(
        method,
        "initialize"
            | "ping"
            | "tools/list"
            | "tools/call"
            | "notifications/initialized"
            | "notifications/cancelled"
            | "notifications/progress"
    );
    let needs_id = !method.starts_with("notifications/");
    if !allowed
        || reserved_id(msg)
        || msg["jsonrpc"] != "2.0"
        || (needs_id && jsonrpc_id_key(&msg["id"]).is_none())
        || (method == "tools/call"
            && (!msg["params"]["name"].is_string()
                || msg["params"]
                    .get("arguments")
                    .is_some_and(|args| !args.is_object())))
    {
        return Some(
            json!({"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32600,
            "message":"Expected one supported MCP request with a valid ID and object arguments"}}),
        );
    }
    None
}

fn receipt_error(id: &Value, detail: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32001,
        "message":format!("Execution receipt unresolved. Inspect guard_status. A trusted host can use reconcile-mcp with the actual receipt. Do not repeat the action. {detail}")}})
}

/// Bidirectional transparent MCP JSON-RPC 2.0 stdio proxy powered exclusively by
/// the Lean 4 Universal Protocol kernel (`pre_check` on requests + `post_commit` on responses
/// before forwarding, passive `tools/list` discovery, `context_anchor` injection, and crash
/// `pending` preservation).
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
        let protected_paths: Vec<Vec<String>> =
            protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref())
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
            if sb_pol.allow_network {
                "allow"
            } else {
                "BLOCKED"
            }
        );
        crate::os_sandbox::spawn_command_sandboxed(upstream_cmd, workspace_root, &sb_pol)?
    } else {
        crate::daemon::tool_command(&upstream_cmd[0])
            .args(&upstream_cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                format!(
                    "failed to spawn upstream MCP server '{}': {e}",
                    upstream_cmd[0]
                )
            })?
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
    let inventory: InventoryResponse = Arc::new(Mutex::new(None));
    let inventory_bg = inventory.clone();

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
                        let Ok(mut msg) = crate::strict_json::parse(line.trim()) else {
                            // There is no trustworthy id on a malformed envelope.
                            // Keep all affected reservations in the signed journal.
                            if let Ok(mut slot) = inventory_bg.lock() {
                                slot.take();
                            }
                            if let Ok(mut pending) = pending_bg.lock() {
                                for (_, call) in pending.drain() {
                                    let _ = write_json_line(
                                        &client_stdout_bg,
                                        &receipt_error(
                                            &call.request_id,
                                            "Invalid or ambiguous upstream JSON",
                                        ),
                                    );
                                }
                            }
                            continue;
                        };
                        {
                            if reserved_id(&msg) {
                                if let Ok(mut slot) = inventory_bg.lock() {
                                    if slot.as_ref().is_some_and(|(key, _)| msg["id"] == *key) {
                                        if let Some((_, tx)) = slot.take() {
                                            let _ = tx.send(msg);
                                        }
                                    }
                                }
                                // Never leak late internal replies into the client stream.
                                continue;
                            }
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
                                        let warns =
                                            crate::tool_discovery::record_and_check_mcp_tools(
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
                                            if !tools
                                                .iter()
                                                .any(|t| t["name"].as_str() == Some(vname))
                                            {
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
                                    let (_, commit_payload) = extract_mcp_jsonrpc_response(&msg);
                                    let commit_res = match (
                                        protocol::load_spec(
                                            &pctx.workspace,
                                            pctx.agents_md.as_deref(),
                                        ),
                                        warm_bg.as_ref(),
                                    ) {
                                        (Ok(Some(spec)), Some(wk)) => wk.with_kernel(|k| {
                                            protocol::post_commit_with_kernel_ex(
                                                k,
                                                &pctx.workspace,
                                                &spec,
                                                Some(&pending.session),
                                                &pending.tool_name,
                                                &pending.arguments,
                                                commit_payload.as_ref(),
                                                protocol::CallContext {
                                                    channel: crate::protocol::Channel::Mcp,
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
                                            if let Some(anchor) = outcome.context_anchor.as_deref()
                                            {
                                                if append_context_anchor_to_mcp_result(
                                                    &mut msg, anchor,
                                                ) {
                                                    if let Ok(mut s) = serde_json::to_string(&msg) {
                                                        s.push('\n');
                                                        out_line = Some(s);
                                                    }
                                                }
                                            }
                                        }
                                        other => {
                                            let reason = other
                                                .err()
                                                .unwrap_or_else(|| "No matching pre-check".into());
                                            out_line = Some(format!(
                                                "{}\n",
                                                receipt_error(&msg["id"], &reason)
                                            ));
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

        // A broken pipe does not establish whether a side effect happened.
        // Leave unresolved reservations in the log for host reconciliation.
    });

    // Main loop: validate, reserve and only then forward.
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

        let msg: Value = match crate::strict_json::parse(trimmed) {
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

        if let Some(err) = rpc_problem(&msg) {
            write_json_line(&client_stdout, &err)?;
            continue;
        }
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        if let Some(key) = msg.get("id").and_then(jsonrpc_id_key) {
            if pending_calls
                .lock()
                .map_err(|_| "pending lock failed")?
                .contains_key(&key)
                || list_req_ids
                    .lock()
                    .map_err(|_| "list lock failed")?
                    .contains(&key)
            {
                write_json_line(
                    &client_stdout,
                    &receipt_error(&msg["id"], "duplicate in-flight JSON-RPC ID"),
                )?;
                continue;
            }
        }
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
        let tool_use_id = format!("mcp-{}-{call_counter}", std::process::id());
        let Some(pctx) = proto_ctx.as_ref() else {
            return Err("protocol context required".into());
        };
        let session = match protocol::resolve_session(&pctx.workspace, pctx.session.as_deref()) {
            Ok(s) => s.unwrap_or_else(|| "default".into()),
            Err(e) => {
                write_json_line(&client_stdout, &receipt_error(&id, &e))?;
                continue;
            }
        };

        // 1. Universal Protocol Pre-Check using persistent warm Lean 4 kernel (live hot-reload + native `mode: observe`)
        let mut protocol_active = false;
        if let (Some(pctx), Some(wk)) = (proto_ctx.as_ref(), warm_kernel.as_ref()) {
            if let Err(why) = guard_inventory(
                pctx,
                wk,
                &session,
                &tool_use_id,
                tool_name,
                &arguments,
                |request| {
                    let (tx, rx) = mpsc::channel();
                    let key = request["id"].as_str().ok_or("internal ID")?.to_owned();
                    *inventory.lock().map_err(|_| "inventory lock")? = Some((key, tx));
                    let response = writeln!(up_stdin, "{request}")
                        .and_then(|_| up_stdin.flush())
                        .map_err(|e| e.to_string())
                        .and_then(|()| {
                            rx.recv_timeout(Duration::from_secs(15))
                                .map_err(|e| e.to_string())
                        });
                    inventory.lock().map_err(|_| "inventory lock")?.take();
                    response
                },
            ) {
                let denied = build_mcp_deny_response(
                    &id,
                    tool_name,
                    "inventory",
                    "fail_closed_runtime",
                    &why,
                    None,
                    "Check the browser inventory and resolve any pending receipt.",
                );
                write_json_line(&client_stdout, &denied)?;
                continue;
            }
            match protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref()) {
                Ok(Some(spec)) => {
                    let is_obs = pctx.observe || spec.observe_mode;
                    match wk.with_kernel(|k| {
                        protocol::pre_check_with_kernel_ex(
                            k,
                            &pctx.workspace,
                            &spec,
                            Some(&session),
                            tool_name,
                            &arguments,
                            protocol::CallContext {
                                channel: crate::protocol::Channel::Mcp,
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
                                let ids: Vec<&str> =
                                    dec.violations.iter().map(|(i, _)| i.as_str()).collect();
                                let hints: Vec<&str> =
                                    dec.violations.iter().map(|(_, h)| h.as_str()).collect();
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
                        Err(e) => {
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
                    }
                }
                Ok(None) => {}
                Err(e) => {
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
            }
        }

        // 2. Register pending call for race-free Post-Commit when upstream responds, then forward!
        if !protocol_active {
            write_json_line(&client_stdout, &receipt_error(&id, "Pre-check unavailable"))?;
            continue;
        }
        let id_key = jsonrpc_id_key(&id).ok_or("missing MCP request ID")?;
        pending_calls
            .lock()
            .map_err(|_| "pending lock failed")?
            .insert(
                id_key,
                PendingMcpCall {
                    request_id: id.clone(),
                    session,
                    tool_name: tool_name.to_string(),
                    arguments,
                    tool_use_id: tool_use_id.clone(),
                },
            );

        let fwd_res = up_stdin
            .write_all(line.as_bytes())
            .and_then(|_| up_stdin.flush());
        if let Err(e) = fwd_res {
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
    build_mcp_deny_response(
        id,
        tool_name,
        code,
        theorem,
        message,
        needed_approval,
        repair_hint,
    )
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
    let mut guard = out
        .lock()
        .map_err(|_| "stdout mutex poisoned".to_string())?;
    guard
        .write_all(s.as_bytes())
        .map_err(|e| format!("stdout write error: {e}"))?;
    guard
        .flush()
        .map_err(|e| format!("stdout flush error: {e}"))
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
        if let Ok(Value::Object(map)) = crate::strict_json::parse(raw) {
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
        if !h
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            h.push(("Content-Type".into(), "application/json".into()));
        }
        if !h.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
            h.push((
                "Accept".into(),
                "application/json, text/event-stream".into(),
            ));
        }
        if let Some(s) = sid {
            if !h
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("mcp-session-id"))
            {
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
            crate::strict_json::parse_bytes(&resp.body)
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

        let msg: Value = match crate::strict_json::parse(trimmed) {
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

        if let Some(err) = rpc_problem(&msg) {
            write_json_line(&client_stdout, &err)?;
            continue;
        }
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
                    if !has_id
                        && (resp.status_code == 202
                            || resp.status_code == 204
                            || resp.body.is_empty())
                    {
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
        let tool_use_id = format!("http-stdio-mcp-{}-{call_counter}", std::process::id());
        let session =
            protocol::resolve_session(&proto_ctx.workspace, proto_ctx.session.as_deref())?
                .unwrap_or_else(|| "default".into());

        if let Err(why) = guard_inventory(
            &proto_ctx,
            &warm_kernel,
            &session,
            &tool_use_id,
            tool_name,
            &arguments,
            |request| {
                let headers = build_headers(mcp_session_id.as_deref());
                let response = crate::http_mcp::post_jsonrpc_http(
                    upstream_url,
                    &headers,
                    request.to_string().as_bytes(),
                )?;
                if !(200..300).contains(&response.status_code) {
                    return Err("HTTP inventory request failed".into());
                }
                capture_sid(&response, &mut mcp_session_id);
                parse_rpc_resp(&response, &request["id"])
                    .ok_or_else(|| "Missing browser inventory response".into())
            },
        ) {
            let denied = build_mcp_deny_response(
                &id,
                tool_name,
                "inventory",
                "fail_closed_runtime",
                &why,
                None,
                "Check the browser inventory and resolve any pending receipt.",
            );
            write_json_line(&client_stdout, &denied)?;
            continue;
        }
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
                        Some(&session),
                        tool_name,
                        &arguments,
                        protocol::CallContext {
                            channel: crate::protocol::Channel::Mcp,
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
                            let ids: Vec<&str> =
                                dec.violations.iter().map(|(i, _)| i.as_str()).collect();
                            let hints: Vec<&str> =
                                dec.violations.iter().map(|(_, h)| h.as_str()).collect();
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
                    Err(e) => {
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
                }
            }
            Ok(None) => {}
            Err(e) => {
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
        }

        if !protocol_active {
            write_json_line(&client_stdout, &receipt_error(&id, "No active policy"))?;
            continue;
        }
        let hdrs = build_headers(mcp_session_id.as_deref());
        let resp = match crate::http_mcp::post_jsonrpc_http(upstream_url, &hdrs, trimmed.as_bytes())
        {
            Ok(r) => r,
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
                continue;
            }
        };
        capture_sid(&resp, &mut mcp_session_id);

        let mut rpc_msg_opt = parse_rpc_resp(&resp, &id);
        if protocol_active {
            let commit_payload = rpc_msg_opt
                .as_ref()
                .filter(|m| m["id"] == id && (200..300).contains(&resp.status_code))
                .and_then(|m| extract_mcp_jsonrpc_response(m).1);
            if let Some(spec) = loaded_spec.as_ref() {
                match warm_kernel.with_kernel(|k| {
                    protocol::post_commit_with_kernel_ex(
                        k,
                        &proto_ctx.workspace,
                        spec,
                        Some(&session),
                        tool_name,
                        &arguments,
                        commit_payload.as_ref(),
                        protocol::CallContext {
                            channel: crate::protocol::Channel::Mcp,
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
                    other => {
                        let e = other
                            .err()
                            .unwrap_or_else(|| "No matching pre-check".into());
                        rpc_msg_opt = Some(receipt_error(&id, &e));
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
        assert!(
            merged
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer cli-tok")
        );
        assert!(merged.iter().any(|(k, v)| k == "X-Custom" && v == "one"));
        assert!(merged.iter().any(|(k, v)| k == "X-Trace" && v == "abc"));
    }
}
