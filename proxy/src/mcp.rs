use crate::canonicalizer::canonicalize_mcp_tool_call;
use crate::kernel_client::{EvalResponse, KernelClient};
use crate::store::FenceStore;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

/// Abstraction over either the shared zero-daemon `FenceStore` (`flock` + atomic state snapshots)
/// or a standalone embedded `KernelClient`.
pub trait ToolGate {
    fn evaluate_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        workspace_root: &Path,
    ) -> Result<EvalResponse, String>;

    fn is_observe_mode(&self) -> bool {
        false
    }
}

impl ToolGate for KernelClient {
    fn evaluate_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        workspace_root: &Path,
    ) -> Result<EvalResponse, String> {
        let canonical = canonicalize_mcp_tool_call(tool_name, arguments, workspace_root);
        self.evaluate(&canonical)
    }
}

impl ToolGate for FenceStore {
    fn evaluate_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        _workspace_root: &Path,
    ) -> Result<EvalResponse, String> {
        self.eval_tool("mcp", tool_name, arguments)
    }

    fn is_observe_mode(&self) -> bool {
        FenceStore::is_observe_mode(self)
    }
}

/// Transparent MCP JSON-RPC 2.0 stdio proxy.
///
/// - Intercepts `tools/call` requests from the MCP client (agent).
/// - Evaluates via the shared workspace Fence Daemon (or standalone Lean 4 kernel).
/// - On Allow: forwards verbatim to the upstream MCP server.
/// - On Deny: returns a structured MCP tool error (`isError: true`) containing the violated
///   formal theorem, reason, required approval tag, and proof-guided repair hint.
pub fn run_mcp_proxy<G: ToolGate>(
    gate: &mut G,
    workspace_root: &Path,
    upstream_cmd: &[String],
) -> Result<(), String> {
    if upstream_cmd.is_empty() {
        return Err("upstream MCP server command cannot be empty".to_string());
    }

    let mut upstream = Command::new(&upstream_cmd[0])
        .args(&upstream_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn upstream MCP server '{}': {e}", upstream_cmd[0]))?;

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

    // Background forwarder: upstream stdout -> client stdout
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(up_stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if let Ok(mut out) = client_stdout_bg.lock() {
                        let _ = out.write_all(line.as_bytes());
                        let _ = out.flush();
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Main loop: client stdin -> Lean 4 Gate -> upstream stdin (or immediate structured deny)
    let client_stdin = std::io::stdin();
    let mut reader = BufReader::new(client_stdin.lock());
    let mut line = String::new();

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

        let is_tool_call = msg.get("method").and_then(|m| m.as_str()) == Some("tools/call");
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

        let eval = match gate.evaluate_tool(tool_name, &arguments, workspace_root) {
            Ok(ev) => ev,
            Err(e) => {
                // Fail-closed if kernel/daemon communication fails.
                let fail_closed_resp = build_mcp_deny_response(
                    &id,
                    tool_name,
                    "kernelUnavailable",
                    "fail_closed_runtime",
                    &format!("Lean 4 fence error (fail-closed): {e}"),
                    None,
                    "Check Lean 4 kernel / fence daemon health before retrying.",
                );
                write_json_line(&client_stdout, &fail_closed_resp)?;
                continue;
            }
        };

        if eval.decision == "allow" {
            up_stdin
                .write_all(line.as_bytes())
                .map_err(|e| format!("failed forwarding allowed tool call: {e}"))?;
            up_stdin
                .flush()
                .map_err(|e| format!("failed flushing allowed tool call: {e}"))?;
        } else if gate.is_observe_mode() {
            let thm = eval
                .violation
                .as_ref()
                .map(|v| v.theorem.as_str())
                .unwrap_or("unknown");
            let msg = eval
                .violation
                .as_ref()
                .map(|v| v.message.as_str())
                .unwrap_or("violation observed");
            eprintln!(
                "[LeanAgentGuard OBSERVE MODE - WOULD BLOCK | tool={tool_name} | theorem={thm}] {msg}"
            );
            up_stdin
                .write_all(line.as_bytes())
                .map_err(|e| format!("failed forwarding observed tool call: {e}"))?;
            up_stdin
                .flush()
                .map_err(|e| format!("failed flushing observed tool call: {e}"))?;
        } else {
            let deny_resp = format_deny_from_eval(&id, tool_name, &eval);
            write_json_line(&client_stdout, &deny_resp)?;
        }
    }

    drop(up_stdin);
    let _ = reader_handle.join();
    let _ = upstream.wait();
    Ok(())
}

pub fn format_deny_from_eval(id: &Value, tool_name: &str, eval: &EvalResponse) -> Value {
    if let Some(v) = &eval.violation {
        build_mcp_deny_response(
            id,
            tool_name,
            &v.code,
            &v.theorem,
            &v.message,
            v.needed_approval.as_deref(),
            &v.repair_hint,
        )
    } else {
        build_mcp_deny_response(
            id,
            tool_name,
            "denied",
            "unknown",
            "Action denied by Lean 4 policy kernel.",
            None,
            "Review policy constraints.",
        )
    }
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
        "blockedBy": "LeanAgentGuard",
        "tool": tool_name,
        "violationCode": code,
        "provenTheorem": theorem,
        "message": message,
        "neededApproval": needed_approval,
        "repairHint": repair_hint,
    });
    let text = format!(
        "[BLOCKED by LeanAgentGuard | theorem={theorem} | code={code}]\n\
         Reason: {message}\n\
         Repair Hint: {repair_hint}{}",
        needed_approval
            .map(|t| format!("\nApprove once via: agent-guard-proxy approve {t}"))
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
