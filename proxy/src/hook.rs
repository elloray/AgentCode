use crate::daemon::{DEFAULT_SESSION_ID, resolve_kernel_binary};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Pure-protocol hook context shared across Claude, Codex, Cursor, and Gemini hooks.
struct ProtocolHookContext {
    spec: Option<crate::protocol::ProtocolSpec>,
    is_observe: bool,
    safe_commands: Vec<String>,
}

fn load_protocol_hook_context(
    workspace: &Path,
    agents_md: Option<&Path>,
    observe_override: bool,
    task: Option<&str>,
) -> Result<ProtocolHookContext, String> {
    let spec = crate::protocol::load_spec(workspace, agents_md)?;
    crate::protocol::mark_host_task(workspace, task, true)?;
    let safe_commands = spec
        .as_ref()
        .map(|s| s.effective_safe_commands())
        .unwrap_or_default();
    let is_observe = observe_override || spec.as_ref().map(|s| s.observe_mode).unwrap_or(false);
    if is_observe {
        crate::protocol::ensure_observable(workspace, task)?;
    }
    Ok(ProtocolHookContext {
        spec,
        is_observe,
        safe_commands,
    })
}

/// Records `$host:test_pass` directly in the Universal Protocol log on verified test exit 0.
#[allow(clippy::too_many_arguments)]
fn maybe_record_verified_test_pass(
    ctx: &ProtocolHookContext,
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    _plugins: &[String],
    _explicit_audit: Option<&Path>,
    session_id: Option<&str>,
    cmd: &str,
    base_dir: &Path,
) -> Option<String> {
    let spec = ctx.spec.as_ref()?;
    if ctx.is_observe {
        return None;
    }
    if !spec.test_commands.is_empty()
        && base_dir.canonicalize().ok()? != workspace.canonicalize().ok()?
    {
        return None;
    }
    let matched = crate::protocol::match_verified_protocol_test_command(spec, cmd, base_dir)?;
    crate::protocol::record_host_signal(
        workspace,
        kernel_bin,
        agents_md,
        session_id,
        "test_pass",
        json!({"command": cmd, "source":"host-test-hook"}),
    )
    .ok()??;
    Some(matched)
}

/// Runs as a Claude Code / Cursor `PreToolUse` hook (Zero-Daemon Mode).
///
/// Reads a single JSON event from stdin (e.g. `{"tool_name": "Edit", "tool_input": {...}, "cwd": "..."}`),
/// acquires the workspace `flock`, evaluates via the slim 2.7 MB Lean 4 microkernel, atomically updates
/// the session snapshot + SHA-256 audit log, prints the official `PreToolUse` `hookSpecificOutput` JSON,
/// and exits immediately (0 background daemon processes, 0 MB idle RAM).
///
/// Any malformed input, canonicalization error, or kernel failure FAILS CLOSED (denies).
pub fn run_pre_tool_use_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    _plugins: &[String],
    _explicit_socket: Option<&Path>,
    _explicit_audit: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_agent: Option<&str>,
    wait_approval_secs: Option<u64>,
    observe_override: bool,
    exit_code_on_deny: bool,
) -> i32 {
    let mut raw_stdin = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw_stdin) {
        return emit_deny(
            "hookInputError",
            "fail_closed_runtime",
            &format!("Failed to read hook stdin: {e}"),
            None,
            None,
            "Ensure the agent client passes valid PreToolUse JSON on stdin.",
            exit_code_on_deny,
        );
    }

    let payload: Value = match crate::strict_json::parse(raw_stdin.trim()) {
        Ok(v) => v,
        Err(e) => {
            return emit_deny(
                "hookJsonError",
                "fail_closed_runtime",
                &format!("Invalid hook JSON payload (fail-closed): {e}"),
                None,
                None,
                "Pass valid JSON containing 'tool_name' and 'tool_input'.",
                exit_code_on_deny,
            );
        }
    };

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("<missing>");

    let tool_input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    // Auto-extract per-session identifier from Claude Code / Cursor hook JSON for strict isolation.
    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let kernel_bin = match resolve_kernel_binary(explicit_kernel, &workspace) {
        Ok(k) => k,
        Err(e) => {
            return emit_deny(
                "kernelNotFound",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Build Lean 4 kernel with './scripts/build.sh' or set AGENT_GUARD_KERNEL.",
                exit_code_on_deny,
            );
        }
    };

    let pctx = match load_protocol_hook_context(
        &workspace,
        agents_md,
        observe_override,
        session_id.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            return emit_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check the ```agent-protocol block in AGENTS.md via 'agents-lean check'.",
                exit_code_on_deny,
            );
        }
    };
    let is_observe = pctx.is_observe;
    let safe_commands = &pctx.safe_commands;
    let enforce_proto_shell = pctx
        .spec
        .as_ref()
        .map(|s| !s.allow_raw_shell)
        .unwrap_or(false);
    let base_dir = hook_cwd.as_deref().unwrap_or(workspace.as_path());

    // Universal Protocol Engine (```agent-protocol in AGENTS.md): O(1) FastState check
    // mathematically proven identical to full-log Spec (`theorem checkFast_eq_allowed`).
    let tool_use_id = payload.get("tool_use_id").and_then(|v| v.as_str());
    let (proto_tool, proto_input) = if pctx.spec.is_some() && is_codex_shell_tool(tool_name) {
        if let Some(cmd) = tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .or_else(|| tool_input.get("CommandLine"))
            .and_then(|v| v.as_str())
        {
            match classify_shell_for_protocol(
                cmd,
                base_dir,
                &workspace,
                safe_commands,
                enforce_proto_shell,
            ) {
                Ok(pair) => pair,
                Err(reason) if !is_observe => {
                    if let Err(e) = crate::protocol::record_shell_rejection(
                        &workspace,
                        &kernel_bin,
                        agents_md,
                        session_id.as_deref(),
                        cmd.as_bytes(),
                        rejection_class(cmd, &reason),
                        false,
                    ) {
                        eprintln!("Failed recording blocked command: {e}");
                    }
                    return emit_deny(
                        "safeExecBlocked",
                        "fail_closed_shell_guard",
                        &reason,
                        None,
                        session_id.as_deref(),
                        "Use structured Read/Edit/Write tools, add command prefix to 'safe_commands:' or 'test_commands:' in ```agent-protocol, or opt-in to 'allow_raw_shell: true'.",
                        exit_code_on_deny,
                    );
                }
                Err(reason) => {
                    eprintln!("[agents.lean OBSERVE MODE - WOULD BLOCK] {reason}");
                    ("Bash".to_string(), tool_input.clone())
                }
            }
        } else {
            (tool_name.to_string(), tool_input.clone())
        }
    } else {
        (tool_name.to_string(), tool_input.clone())
    };

    match crate::protocol::pre_check_ex(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        &proto_tool,
        &proto_input,
        crate::protocol::CallContext {
            channel: crate::protocol::Channel::Hook,
            tool_use_id,
            cwd: hook_cwd.as_deref(),
            agent_id: explicit_agent,
            wait_approval_secs,
            now_ts: None,
            observe_mode: is_observe,
        },
    ) {
        Ok(Some(dec)) => {
            if !dec.allow {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                let message = format!(
                    "Protocol rule(s) [{}] not satisfied for '{tool_name}' (log #{}).",
                    ids.join(", "),
                    dec.seq
                );
                if is_observe && !dec.hard_deny {
                    eprintln!(
                        "[agents.lean OBSERVE MODE - WOULD BLOCK | theorem=checkFast_eq_allowed] {message}"
                    );
                } else {
                    return emit_deny(
                        "protocolRuleViolated",
                        "checkFast_eq_allowed",
                        &message,
                        None,
                        session_id.as_deref(),
                        &hints.join("\n"),
                        exit_code_on_deny,
                    );
                }
            }
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow"
                }
            });
            println!("{out}");
            return 0;
        }
        Ok(None) => {
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow"
                }
            });
            println!("{out}");
            return 0;
        }
        Err(e) if !is_observe => {
            return emit_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check the ```agent-protocol block in AGENTS.md via 'agents-lean check'.",
                exit_code_on_deny,
            );
        }
        Err(e) => {
            eprintln!("[agents.lean OBSERVE MODE] protocol error: {e}");
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow"
                }
            });
            println!("{out}");
            return 0;
        }
    }
}

/// A post-hook cannot undo a dispatched operation. Keep the reservation,
/// tell the host what to reconcile and never mint evidence on this path.
fn post_problem(host: &str, payload: &Value, reason: &str) -> i32 {
    let tid = payload["tool_use_id"].as_str().unwrap_or("unidentified");
    let message = format!(
        "Unresolved tool receipt ({tid}): {reason}. Check agents-lean status --json and resubmit the actual result for the original request. Do not retry the side effect."
    );
    eprintln!("[agents.lean] {message}");
    let out = match host {
        "cursor" => {
            json!({"additional_context":message,"agentMessage":message,"userMessage":message})
        }
        "gemini" => {
            json!({"decision":"deny","reason":message,"hookSpecificOutput":{"hookEventName":"AfterTool","additionalContext":message}})
        }
        _ => json!({"decision":"block","reason":message}),
    };
    println!("{out}");
    0
}

/// Runs as a Claude Code `PostToolUse` hook for verified test-pass auto-unlocking.
///
/// Only when the host harness reports that a verified test command (`test_commands:` or a standard
/// test runner allowlisted in `safe_commands:`, with zero piping/chaining) completed with exit 0,
/// records trusted `HostEvent.recordTestPass` into that exact `session_id` through a matched test receipt.
/// Never blocks tool flow; fails closed (does NOT record test pass) on any ambiguity or non-zero exit.
pub fn run_post_tool_use_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    plugins: &[String],
    explicit_audit: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_agent: Option<&str>,
) -> i32 {
    let mut raw_stdin = String::new();
    if std::io::stdin().read_to_string(&mut raw_stdin).is_err() {
        println!("{{}}");
        return 0;
    }
    let Ok(payload) = crate::strict_json::parse(raw_stdin.trim()) else {
        return post_problem(
            "claude",
            &Value::Null,
            "Invalid or ambiguous PostToolUse JSON",
        );
    };

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // Commit the REAL result of every tool call into the protocol log (O(1) FastState, never blocks).
    // If `context_anchor: true` is configured, capture deterministic working-memory summary to
    // inject back into `additionalContext` (anti-compaction anchoring!).
    let mut context_notes: Vec<String> = Vec::new();
    {
        let sid: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
            payload
                .get("session_id")
                .or_else(|| payload.get("conversation_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
        let cwd: Option<PathBuf> = payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let ws: PathBuf = match explicit_workspace {
            Some(w) => w.to_path_buf(),
            None => cwd
                .clone()
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
        };
        {
            let kb = match resolve_kernel_binary(explicit_kernel, &ws) {
                Ok(kb) => kb,
                Err(err) => return post_problem("claude", &payload, &err),
            };
            let input = payload
                .get("tool_input")
                .or_else(|| payload.get("input"))
                .or_else(|| payload.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let resp = payload
                .get("tool_response")
                .or_else(|| payload.get("tool_result"))
                .or_else(|| payload.get("response"));
            let pctx_opt = load_protocol_hook_context(&ws, agents_md, false, None).ok();
            let sc: Vec<String> = pctx_opt
                .as_ref()
                .map(|c| c.safe_commands.clone())
                .unwrap_or_default();
            let (commit_tool, commit_input) = if is_codex_shell_tool(tool_name) {
                let bdir = cwd.as_deref().unwrap_or(ws.as_path());
                input
                    .get("command")
                    .or_else(|| input.get("cmd"))
                    .or_else(|| input.get("CommandLine"))
                    .and_then(|v| v.as_str())
                    .and_then(|cmd| classify_shell_for_protocol(cmd, bdir, &ws, &sc, false).ok())
                    .unwrap_or_else(|| (tool_name.to_string(), input.clone()))
            } else {
                (tool_name.to_string(), input.clone())
            };
            match crate::protocol::post_commit_ex(
                &ws,
                &kb,
                agents_md,
                sid.as_deref(),
                &commit_tool,
                &commit_input,
                resp,
                crate::protocol::CallContext {
                    channel: crate::protocol::Channel::Hook,
                    tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
                    cwd: cwd.as_deref(),
                    agent_id: explicit_agent,
                    wait_approval_secs: None,
                    now_ts: None,
                    observe_mode: false,
                },
            ) {
                Ok(Some(outcome)) => {
                    if let Some(anchor) = outcome.context_anchor {
                        context_notes.push(anchor);
                    }
                }
                Ok(None) => {
                    return post_problem("claude", &payload, "Missing post-call reservation");
                }
                Err(e) => return post_problem("claude", &payload, &e),
            }
        }
    }

    let emit_post_context = |notes: &[String]| {
        if notes.is_empty() {
            println!("{{}}");
        } else {
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": notes.join("\n")
                }
            });
            println!("{out}");
        }
    };

    if !matches!(
        tool_name,
        "Bash"
            | "Shell"
            | "Terminal"
            | "bash"
            | "run_command"
            | "exec_command"
            | "shell"
            | "shell_command"
    ) {
        emit_post_context(&context_notes);
        return 0;
    }

    let tool_input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let Some(cmd) = tool_input
        .get("command")
        .or_else(|| tool_input.get("cmd"))
        .or_else(|| tool_input.get("CommandLine"))
        .and_then(|v| v.as_str())
    else {
        emit_post_context(&context_notes);
        return 0;
    };

    // Fail-closed verification that the host harness reported exit code 0 / no error.
    let tool_response = payload
        .get("tool_response")
        .or_else(|| payload.get("tool_result"))
        .or_else(|| payload.get("response"));
    if !verified_test_exit(tool_response) {
        emit_post_context(&context_notes);
        return 0;
    }

    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let Ok(kernel_bin) = resolve_kernel_binary(explicit_kernel, &workspace) else {
        emit_post_context(&context_notes);
        return 0;
    };
    let Ok(pctx) = load_protocol_hook_context(&workspace, agents_md, false, None) else {
        emit_post_context(&context_notes);
        return 0;
    };
    let base_dir = hook_cwd.as_deref().unwrap_or(workspace.as_path());
    if let Some(matched) = maybe_record_verified_test_pass(
        &pctx,
        &workspace,
        &kernel_bin,
        agents_md,
        plugins,
        explicit_audit,
        session_id.as_deref(),
        cmd,
        base_dir,
    ) {
        context_notes.push(format!(
            "[agents.lean] Verified test command '{matched}' succeeded (exit 0) -> recorded $host:test_pass."
        ));
    }
    emit_post_context(&context_notes);
    0
}

/// Fail-closed check on Claude Code `PostToolUse` `tool_response` payload.
/// Only returns `true` when the host payload unambiguously indicates exit 0 / no error.
pub(crate) fn verified_test_exit(resp: Option<&Value>) -> bool {
    let Some(value) = resp else {
        return false;
    };
    if crate::adapters::response_failed(value)
        || value
            .get("executedTests")
            .is_some_and(|n| n.as_u64().unwrap_or_default() == 0)
    {
        return false;
    }
    [value, &value["metadata"]].into_iter().any(|receipt| {
        ["exit_code", "exitCode", "returnCode", "return_code"]
            .iter()
            .any(|k| receipt[*k].as_i64() == Some(0))
    })
}

fn emit_deny(
    code: &str,
    theorem: &str,
    message: &str,
    needed_approval: Option<&str>,
    session_id: Option<&str>,
    repair_hint: &str,
    exit_code_on_deny: bool,
) -> i32 {
    let sess_flag = session_id
        .filter(|s| !s.is_empty() && *s != DEFAULT_SESSION_ID)
        .map(|s| format!("--session {s} "))
        .unwrap_or_default();
    let approval_line = needed_approval
        .map(|tag| {
            format!("\nApprove once in operator terminal:\n  agents-lean signal {sess_flag}approve tag={tag}")
        })
        .unwrap_or_default();

    let mut reason =
        format!("[BLOCKED by Agents.lean | theorem={theorem} | code={code}]\nReason: {message}");
    if !crate::codex_exec::enabled() {
        reason.push_str(&format!("\nRepair Hint: {repair_hint}"));
    }
    reason.push_str(&approval_line);

    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason
        }
    });
    println!("{out}");

    if exit_code_on_deny {
        eprintln!("{reason}");
        2
    } else {
        0
    }
}

/// Prints ready-to-paste Claude Code `.claude/settings.json` hook configuration and MCP wrapper.
pub fn print_claude_setup(
    workspace: &Path,
    kernel_bin: &Path,
    portable: bool,
) -> Result<(), String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("failed resolving current executable: {e}"))?;
    let exe_str = crate::cli_ux::shell_path(&exe);
    let ws_str = crate::cli_ux::shell_path(workspace);
    let kernel_str = crate::cli_ux::shell_path(kernel_bin);

    let (pre_cmd, post_cmd, stop_cmd, anchor_cmd) = if portable {
        (
            "agent-guard-proxy hook".to_string(),
            "agent-guard-proxy post-hook".to_string(),
            "agent-guard-proxy stop-hook".to_string(),
            "agent-guard-proxy session-anchor".to_string(),
        )
    } else {
        (
            format!("{exe_str} hook --workspace {ws_str} --kernel {kernel_str}"),
            format!("{exe_str} post-hook --workspace {ws_str} --kernel {kernel_str}"),
            format!("{exe_str} stop-hook --workspace {ws_str} --kernel {kernel_str}"),
            format!("{exe_str} session-anchor --workspace {ws_str} --kernel {kernel_str}"),
        )
    };

    let settings = json!({
        "hooks": {
            "SessionStart": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": anchor_cmd
                        }
                    ]
                }
            ],
            "PreCompact": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": anchor_cmd
                        }
                    ]
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|WebFetch|WebSearch|LS|Glob|Grep|mcp__.*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": pre_cmd
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|WebFetch|WebSearch|LS|Glob|Grep|mcp__.*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": post_cmd
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": stop_cmd
                        }
                    ]
                }
            ]
        }
    });

    println!(
        "=== 1. Claude Code SessionStart + PreCompact + PreToolUse + PostToolUse + Stop Hooks (.claude/settings.json) ==="
    );
    println!(
        "{}\n",
        serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?
    );

    println!("=== 2. Operator Control Commands (run in a separate terminal) ===");
    println!("  # Check live fence state (taint, readPaths, testsPassed, approvals)");
    println!("  {exe_str} status --workspace {ws_str}\n");
    println!("  # Run verified test suite & unlock protected branch pushes on exit 0");
    println!("  {exe_str} run-test --workspace {ws_str} -- cargo test\n");
    println!("  # Grant a single-use human approval signal when requested by a blocked action");
    println!("  {exe_str} signal --workspace {ws_str} approve\n");
    println!("  # Offline SHA-256 + Lean 4 replay audit verification");
    println!("  {exe_str} verify --workspace {ws_str}");
    Ok(())
}

/// Maps a Cursor native hook JSON payload (`beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`)
/// into `(tool_name, tool_input)` fail-closed.
pub(crate) fn extract_cursor_hook_tool(payload: &Value) -> (String, Value) {
    let event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if matches!(event, "beforeShellExecution" | "afterShellExecution")
        || (event.is_empty()
            && payload.get("command").is_some()
            && payload.get("tool_name").is_none())
    {
        let cmd = payload
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return ("Bash".to_string(), json!({ "command": cmd }));
    }

    if event == "afterFileEdit" {
        let fp = payload
            .get("file_path")
            .or_else(|| payload.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return ("Edit".to_string(), json!({ "file_path": fp }));
    }

    if event == "beforeReadFile"
        || (event.is_empty()
            && payload.get("file_path").is_some()
            && payload.get("tool_name").is_none())
    {
        let fp = payload
            .get("file_path")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return ("Read".to_string(), json!({ "file_path": fp }));
    }

    // `beforeMCPExecution` or generic tool event
    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("<missing>")
        .to_string();

    let raw_input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    // Cursor may pass `tool_input` as a JSON-encoded string; parse it cleanly.
    let tool_input = match raw_input {
        Value::String(ref s) => crate::strict_json::parse(s).unwrap_or(Value::Null),
        other => other,
    };

    (tool_name, tool_input)
}

/// Runs as a Cursor Native Hook (`.cursor/hooks.json`: `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`).
/// Emits Cursor's official `{"permission": "allow" | "deny", "userMessage": ..., "agentMessage": ...}` JSON.
#[allow(clippy::too_many_arguments)]
pub fn run_cursor_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    plugins: &[String],
    explicit_audit: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_agent: Option<&str>,
    wait_approval_secs: Option<u64>,
    observe_override: bool,
    exit_code_on_deny: bool,
) -> i32 {
    let mut raw_stdin = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw_stdin) {
        return emit_cursor_deny(
            "hookInputError",
            "fail_closed_runtime",
            &format!("Failed reading Cursor hook stdin: {e}"),
            None,
            None,
            "Ensure Cursor passes valid hook JSON on stdin.",
            exit_code_on_deny,
        );
    }

    let payload: Value = match crate::strict_json::parse(raw_stdin.trim()) {
        Ok(v) => v,
        Err(e) => {
            return emit_cursor_deny(
                "hookJsonError",
                "fail_closed_runtime",
                &format!("Invalid Cursor hook JSON (fail-closed): {e}"),
                None,
                None,
                "Verify .cursor/hooks.json hook configuration.",
                exit_code_on_deny,
            );
        }
    };

    let (tool_name, tool_input) = extract_cursor_hook_tool(&payload);
    if !tool_input.is_object() {
        return emit_cursor_deny(
            "hookJsonError",
            "fail_closed_runtime",
            "Invalid or ambiguous Cursor arguments",
            None,
            None,
            "Send one JSON object.",
            exit_code_on_deny,
        );
    }

    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("conversation_id")
            .or_else(|| payload.get("session_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            payload
                .get("workspace_roots")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
        });

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let kernel_bin = match resolve_kernel_binary(explicit_kernel, &workspace) {
        Ok(k) => k,
        Err(e) => {
            return emit_cursor_deny(
                "kernelNotFound",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Build Lean 4 kernel with './scripts/build.sh' or set AGENT_GUARD_KERNEL.",
                exit_code_on_deny,
            );
        }
    };

    let pctx = match load_protocol_hook_context(
        &workspace,
        agents_md,
        observe_override,
        session_id.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            return emit_cursor_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check ```agent-protocol via 'agents-lean check'.",
                exit_code_on_deny,
            );
        }
    };
    let is_observe = pctx.is_observe;
    let safe_commands = &pctx.safe_commands;
    let enforce_proto_shell = pctx
        .spec
        .as_ref()
        .map(|s| !s.allow_raw_shell)
        .unwrap_or(false);
    let base_dir = hook_cwd.as_deref().unwrap_or(workspace.as_path());

    let cursor_event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if matches!(
        cursor_event,
        "sessionStart" | "SessionStart" | "preCompact" | "PreCompact"
    ) {
        let source = payload
            .get("source")
            .or_else(|| payload.get("trigger"))
            .and_then(|v| v.as_str())
            .unwrap_or(cursor_event);
        if let Ok(Some(snapshot)) = crate::protocol::build_session_anchor_snapshot(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            source,
        ) {
            println!(
                "{}",
                json!({
                    "additional_context": snapshot,
                    "agentMessage": snapshot
                })
            );
        } else {
            println!("{{}}");
        }
        return 0;
    }
    if matches!(cursor_event, "stop" | "Stop" | "SessionEnd") {
        match crate::protocol::check_stop_gate(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            explicit_agent,
        ) {
            Ok(Some(dec)) if !dec.allow && !is_observe => {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                let reason = format!(
                    "[BLOCKED by agents.lean Stop-Gate | theorem=obligate_blocks_unfulfilled]\n\
                     Unfulfilled obligation(s) [{}] prevent ending this Cursor session (log #{}):\n{}",
                    ids.join(", "),
                    dec.seq,
                    hints.join("\n")
                );
                println!(
                    "{}",
                    json!({
                        "permission": "deny",
                        "userMessage": format!("agents.lean Stop-Gate blocked completion: {}", ids.join(", ")),
                        "agentMessage": reason,
                        "followup_message": reason,
                    })
                );
                if exit_code_on_deny {
                    eprintln!("{reason}");
                    return 2;
                }
                return 0;
            }
            Err(e) if !is_observe => {
                return emit_cursor_deny(
                    "stopGateError",
                    "fail_closed_runtime",
                    &e,
                    None,
                    session_id.as_deref(),
                    "Check ```agent-protocol via 'agents-lean check'.",
                    exit_code_on_deny,
                );
            }
            _ => {
                println!("{{}}");
                return 0;
            }
        }
    }
    if cursor_event.starts_with("after") {
        let mut notes: Vec<String> = Vec::new();
        if cursor_event == "afterFileEdit" {
            if let Ok(Some(outcome)) = crate::protocol::record_observed_tool_event(
                &workspace,
                &kernel_bin,
                agents_md,
                session_id.as_deref(),
                &tool_name,
                &tool_input,
                hook_cwd.as_deref(),
                explicit_agent,
            ) {
                if let Some(anchor) = outcome.context_anchor {
                    notes.push(anchor);
                }
            }
            if notes.is_empty() {
                println!("{{}}");
            } else {
                let msg = notes.join("\n");
                println!(
                    "{}",
                    json!({"additional_context": msg, "agentMessage": msg})
                );
            }
            return 0;
        }
        let resp = payload
            .get("result_json")
            .or_else(|| payload.get("tool_response"))
            .or_else(|| payload.get("output"))
            .or_else(|| payload.get("response"))
            .cloned();
        let (commit_tool, commit_input) = if is_codex_shell_tool(&tool_name) {
            tool_input
                .get("command")
                .or_else(|| tool_input.get("cmd"))
                .and_then(|v| v.as_str())
                .and_then(|cmd| {
                    classify_shell_for_protocol(cmd, base_dir, &workspace, safe_commands, false)
                        .ok()
                })
                .unwrap_or_else(|| (tool_name.clone(), tool_input.clone()))
        } else {
            (tool_name.clone(), tool_input.clone())
        };
        match crate::protocol::post_commit_ex(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            &commit_tool,
            &commit_input,
            resp.as_ref(),
            crate::protocol::CallContext {
                channel: crate::protocol::Channel::Hook,
                tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
                cwd: hook_cwd.as_deref(),
                agent_id: explicit_agent,
                wait_approval_secs: None,
                now_ts: None,
                observe_mode: false,
            },
        ) {
            Ok(Some(outcome)) => {
                if let Some(anchor) = outcome.context_anchor {
                    notes.push(anchor);
                }
            }
            Ok(None) => return post_problem("cursor", &payload, "Missing post-call reservation"),
            Err(e) => return post_problem("cursor", &payload, &e),
        }
        if is_codex_shell_tool(&tool_name) && verified_test_exit(resp.as_ref()) {
            if let Some(cmd) = tool_input
                .get("command")
                .or_else(|| tool_input.get("cmd"))
                .and_then(|v| v.as_str())
            {
                if let Some(matched) = maybe_record_verified_test_pass(
                    &pctx,
                    &workspace,
                    &kernel_bin,
                    agents_md,
                    plugins,
                    explicit_audit,
                    session_id.as_deref(),
                    cmd,
                    base_dir,
                ) {
                    notes.push(format!(
                        "[agents.lean] Verified test command '{matched}' succeeded (exit 0) -> recorded $host:test_pass."
                    ));
                }
            }
        }
        if notes.is_empty() {
            println!("{{}}");
        } else {
            let msg = notes.join("\n");
            println!(
                "{}",
                json!({"additional_context": msg, "agentMessage": msg})
            );
        }
        return 0;
    }

    let (proto_tool, proto_input) = if pctx.spec.is_some() && is_codex_shell_tool(&tool_name) {
        if let Some(cmd) = tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .and_then(|v| v.as_str())
        {
            match classify_shell_for_protocol(
                cmd,
                base_dir,
                &workspace,
                safe_commands,
                enforce_proto_shell,
            ) {
                Ok(pair) => pair,
                Err(reason) if !is_observe => {
                    if let Err(e) = crate::protocol::record_shell_rejection(
                        &workspace,
                        &kernel_bin,
                        agents_md,
                        session_id.as_deref(),
                        cmd.as_bytes(),
                        rejection_class(cmd, &reason),
                        false,
                    ) {
                        eprintln!("Failed recording blocked command: {e}");
                    }
                    return emit_cursor_deny(
                        "safeExecBlocked",
                        "fail_closed_shell_guard",
                        &reason,
                        None,
                        session_id.as_deref(),
                        "Use structured tools or add prefix to 'safe_commands:' / 'test_commands:' in ```agent-protocol.",
                        exit_code_on_deny,
                    );
                }
                Err(_) => ("Bash".to_string(), tool_input.clone()),
            }
        } else {
            (tool_name.clone(), tool_input.clone())
        }
    } else {
        (tool_name.clone(), tool_input.clone())
    };
    match crate::protocol::pre_check_ex(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        &proto_tool,
        &proto_input,
        crate::protocol::CallContext {
            channel: crate::protocol::Channel::Hook,
            tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
            cwd: hook_cwd.as_deref(),
            agent_id: explicit_agent,
            wait_approval_secs,
            now_ts: None,
            observe_mode: is_observe,
        },
    ) {
        Ok(Some(dec)) => {
            if !dec.allow && (dec.hard_deny || !is_observe) {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                return emit_cursor_deny(
                    "protocolRuleViolated",
                    "checkFast_eq_allowed",
                    &format!(
                        "Protocol rule(s) [{}] not satisfied for '{tool_name}'.",
                        ids.join(", ")
                    ),
                    None,
                    session_id.as_deref(),
                    &hints.join("\n"),
                    exit_code_on_deny,
                );
            }
            println!("{}", json!({"permission": "allow"}));
            return 0;
        }
        Ok(None) => {
            println!("{}", json!({"permission": "allow"}));
            return 0;
        }
        Err(e) if !is_observe => {
            return emit_cursor_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check ```agent-protocol via 'agents-lean check'.",
                exit_code_on_deny,
            );
        }
        Err(_) => {
            println!("{}", json!({"permission": "allow"}));
            return 0;
        }
    }
}

fn emit_cursor_deny(
    code: &str,
    theorem: &str,
    message: &str,
    needed_approval: Option<&str>,
    session_id: Option<&str>,
    repair_hint: &str,
    exit_code_on_deny: bool,
) -> i32 {
    let sess_flag = session_id
        .filter(|s| !s.is_empty() && *s != DEFAULT_SESSION_ID)
        .map(|s| format!("--session {s} "))
        .unwrap_or_default();
    let approval_line = needed_approval
        .map(|tag| format!("\nApprove once: agents-lean signal {sess_flag}approve tag={tag}"))
        .unwrap_or_default();
    let agent_msg = format!(
        "[BLOCKED by Agents.lean | theorem={theorem} | code={code}]\n\
         Reason: {message}\n\
         Repair Hint: {repair_hint}{approval_line}"
    );
    let user_msg = format!("Agents.lean blocked action ({code}): {message}");
    println!(
        "{}",
        json!({
            "permission": "deny",
            "userMessage": user_msg,
            "agentMessage": agent_msg
        })
    );
    if exit_code_on_deny {
        eprintln!("{agent_msg}");
        2
    } else {
        0
    }
}

/// Runs as a Gemini CLI `BeforeTool` hook (`.gemini/settings.json`).
/// Emits `{"decision": "allow"}` or `{"decision": "deny", "reason": "..."}`.
#[allow(clippy::too_many_arguments)]
pub fn run_gemini_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    plugins: &[String],
    explicit_audit: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_agent: Option<&str>,
    wait_approval_secs: Option<u64>,
    observe_override: bool,
    exit_code_on_deny: bool,
) -> i32 {
    let mut raw_stdin = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw_stdin) {
        return emit_gemini_deny(
            &format!("[BLOCKED by Agents.lean] Failed reading hook stdin: {e}"),
            exit_code_on_deny,
        );
    }
    let payload: Value = match crate::strict_json::parse(raw_stdin.trim()) {
        Ok(v) => v,
        Err(e) => {
            return emit_gemini_deny(
                &format!("[BLOCKED by Agents.lean] Invalid JSON payload (fail-closed): {e}"),
                exit_code_on_deny,
            );
        }
    };

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("<missing>");
    let tool_input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let kernel_bin = match resolve_kernel_binary(explicit_kernel, &workspace) {
        Ok(k) => k,
        Err(e) => {
            return emit_gemini_deny(&format!("[BLOCKED by agents.lean] {e}"), exit_code_on_deny);
        }
    };
    let pctx = match load_protocol_hook_context(
        &workspace,
        agents_md,
        observe_override,
        session_id.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            return emit_gemini_deny(&format!("[BLOCKED by agents.lean] {e}"), exit_code_on_deny);
        }
    };
    let is_observe = pctx.is_observe;
    let safe_commands = &pctx.safe_commands;
    let enforce_proto_shell = pctx
        .spec
        .as_ref()
        .map(|s| !s.allow_raw_shell)
        .unwrap_or(false);
    let base_dir = hook_cwd.as_deref().unwrap_or(workspace.as_path());

    let gemini_event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if matches!(gemini_event, "SessionStart" | "PreCompress") {
        let source = payload
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or(gemini_event);
        if let Ok(Some(snapshot)) = crate::protocol::build_session_anchor_snapshot(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            source,
        ) {
            println!(
                "{}",
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": gemini_event,
                        "additionalContext": snapshot
                    },
                    "systemMessage": snapshot
                })
            );
        } else {
            println!("{{}}");
        }
        return 0;
    }
    if matches!(gemini_event, "AfterAgent" | "SessionEnd" | "Stop") {
        match crate::protocol::check_stop_gate(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            explicit_agent,
        ) {
            Ok(Some(dec)) if !dec.allow && !is_observe => {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                let reason = format!(
                    "[BLOCKED by agents.lean Stop-Gate | theorem=obligate_blocks_unfulfilled]\nUnfulfilled obligation(s) [{}] prevent ending turn (log #{}):\n{}",
                    ids.join(", "),
                    dec.seq,
                    hints.join("\n")
                );
                return emit_gemini_deny(&reason, exit_code_on_deny);
            }
            Err(e) if !is_observe => {
                return emit_gemini_deny(
                    &format!("[BLOCKED by agents.lean Stop-Gate] {e}"),
                    exit_code_on_deny,
                );
            }
            _ => {
                println!("{}", json!({"decision": "allow"}));
                return 0;
            }
        }
    }
    if gemini_event == "AfterTool" {
        let mut notes: Vec<String> = Vec::new();
        let resp = payload
            .get("tool_response")
            .or_else(|| payload.get("tool_result"))
            .or_else(|| payload.get("response"));
        let (commit_tool, commit_input) = if is_codex_shell_tool(tool_name) {
            tool_input
                .get("command")
                .or_else(|| tool_input.get("cmd"))
                .or_else(|| tool_input.get("CommandLine"))
                .and_then(|v| v.as_str())
                .and_then(|cmd| {
                    classify_shell_for_protocol(cmd, base_dir, &workspace, safe_commands, false)
                        .ok()
                })
                .unwrap_or_else(|| (tool_name.to_string(), tool_input.clone()))
        } else {
            (tool_name.to_string(), tool_input.clone())
        };
        match crate::protocol::post_commit_ex(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            &commit_tool,
            &commit_input,
            resp,
            crate::protocol::CallContext {
                channel: crate::protocol::Channel::Hook,
                tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
                cwd: hook_cwd.as_deref(),
                agent_id: explicit_agent,
                wait_approval_secs: None,
                now_ts: None,
                observe_mode: false,
            },
        ) {
            Ok(Some(outcome)) => {
                if let Some(anchor) = outcome.context_anchor {
                    notes.push(anchor);
                }
            }
            Ok(None) => return post_problem("gemini", &payload, "Missing post-call reservation"),
            Err(e) => return post_problem("gemini", &payload, &e),
        }
        if is_codex_shell_tool(tool_name) && verified_test_exit(resp) {
            if let Some(cmd) = tool_input
                .get("command")
                .or_else(|| tool_input.get("cmd"))
                .or_else(|| tool_input.get("CommandLine"))
                .and_then(|v| v.as_str())
            {
                if let Some(matched) = maybe_record_verified_test_pass(
                    &pctx,
                    &workspace,
                    &kernel_bin,
                    agents_md,
                    plugins,
                    explicit_audit,
                    session_id.as_deref(),
                    cmd,
                    base_dir,
                ) {
                    notes.push(format!(
                        "[agents.lean] Verified test command '{matched}' succeeded (exit 0) -> recorded $host:test_pass."
                    ));
                }
            }
        }
        if notes.is_empty() {
            println!("{{}}");
        } else {
            println!(
                "{}",
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "AfterTool",
                        "additionalContext": notes.join("\n")
                    }
                })
            );
        }
        return 0;
    }

    let (proto_tool, proto_input) = if pctx.spec.is_some() && is_codex_shell_tool(tool_name) {
        if let Some(cmd) = tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .or_else(|| tool_input.get("CommandLine"))
            .and_then(|v| v.as_str())
        {
            match classify_shell_for_protocol(
                cmd,
                base_dir,
                &workspace,
                safe_commands,
                enforce_proto_shell,
            ) {
                Ok(pair) => pair,
                Err(reason) if !is_observe => {
                    if let Err(e) = crate::protocol::record_shell_rejection(
                        &workspace,
                        &kernel_bin,
                        agents_md,
                        session_id.as_deref(),
                        cmd.as_bytes(),
                        rejection_class(cmd, &reason),
                        false,
                    ) {
                        eprintln!("Failed recording blocked command: {e}");
                    }
                    return emit_gemini_deny(
                        &format!("[BLOCKED by agents.lean] {reason}"),
                        exit_code_on_deny,
                    );
                }
                Err(_) => ("Bash".to_string(), tool_input.clone()),
            }
        } else {
            (tool_name.to_string(), tool_input.clone())
        }
    } else {
        (tool_name.to_string(), tool_input.clone())
    };
    match crate::protocol::pre_check_ex(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        &proto_tool,
        &proto_input,
        crate::protocol::CallContext {
            channel: crate::protocol::Channel::Hook,
            tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
            cwd: hook_cwd.as_deref(),
            agent_id: explicit_agent,
            wait_approval_secs,
            now_ts: None,
            observe_mode: is_observe,
        },
    ) {
        Ok(Some(dec)) => {
            if !dec.allow && (dec.hard_deny || !is_observe) {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                let reason = format!(
                    "[BLOCKED by agents.lean | theorem=checkFast_eq_allowed | code=protocolRuleViolated]\nReason: Protocol rule(s) [{}] not satisfied for '{tool_name}'.\nRepair Hint: {}",
                    ids.join(", "),
                    hints.join("\n")
                );
                return emit_gemini_deny(&reason, exit_code_on_deny);
            }
            println!("{}", json!({"decision": "allow"}));
            return 0;
        }
        Ok(None) => {
            println!("{}", json!({"decision": "allow"}));
            return 0;
        }
        Err(e) if !is_observe => {
            return emit_gemini_deny(&format!("[BLOCKED by agents.lean] {e}"), exit_code_on_deny);
        }
        Err(_) => {
            println!("{}", json!({"decision": "allow"}));
            return 0;
        }
    }
}

fn emit_gemini_deny(reason: &str, exit_code_on_deny: bool) -> i32 {
    println!("{}", json!({"decision": "deny", "reason": reason}));
    if exit_code_on_deny {
        eprintln!("{reason}");
        2
    } else {
        0
    }
}

/// Codex CLI may emit an exact quoted heredoc as a Bash event. Match only
/// this literal form. Unquoted bodies permit shell expansion and must not run.
fn literal_patch(cmd: &str) -> Option<&str> {
    let (header, tail) = cmd.split_once('\n')?;
    let tag = header.strip_prefix("apply_patch <<'")?.strip_suffix('\'')?;
    if tag.is_empty() || !tag.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return None;
    }
    let (body, last) = tail.strip_suffix('\n').unwrap_or(tail).rsplit_once('\n')?;
    if last != tag
        || body.lines().any(|line| line == tag)
        || !body.starts_with("*** Begin Patch\n")
        || !body.ends_with("\n*** End Patch")
    {
        return None;
    }
    Some(body)
}

/// A successful read may be reported as raw stdout without an exit status.
/// Compare with the real file. String-only receipts never grant a test pass.
fn codex_receipt(tool: &str, input: &Value, base: &Path, raw: Option<&Value>) -> Option<Value> {
    let text = raw?.as_str()?;
    let path = base.join(input["file_path"].as_str()?);
    let ok = match tool {
        "Read" => std::fs::read_to_string(path).is_ok_and(|s| {
            s == text || (!text.is_empty() && (s.starts_with(text) || s.ends_with(text)))
        }),
        _ => return None,
    };
    ok.then(|| json!({"success":true,"verifiedBy":"host-filesystem"}))
}

/// Parses OpenAI Codex CLI's native `apply_patch` payload into individual `(tool_name, file_path)`
/// operations so the Lean kernel checks every touched file, including both ends of a move.
pub(crate) fn parse_codex_apply_patch(
    tool_input: &Value,
) -> Result<Vec<(&'static str, String)>, String> {
    crate::patch::operations(tool_input)
}

pub(crate) fn rejection_class(command: &str, reason: &str) -> &'static str {
    if command.contains(['$', '`']) {
        "expansion"
    } else if command.contains([';', '|', '&', '<', '>']) {
        "compound"
    } else if reason.contains("scope") || command.contains("../") {
        "scope"
    } else if reason.contains("unrecognized") {
        "unrecognized"
    } else if reason.contains("syntax") {
        "syntax"
    } else {
        "arguments"
    }
}

fn safe_reason(tool_name: &str) -> &'static str {
    if tool_name.starts_with("bash:unsupported_cmd:") {
        "unrecognized executable"
    } else if tool_name.contains("outside") || tool_name.contains("escape") {
        "path outside workspace scope"
    } else if tool_name.contains("unparseable") || tool_name.contains("metachar") {
        "unsupported shell syntax"
    } else {
        "unsupported arguments"
    }
}

/// Projects clean Codex shell commands (`cat src/a.rs`, `git push origin main`, `rm tmp.txt`, `curl ...`)
/// through Safe-Exec into canonical Universal Protocol tool calls (`Read`, `git_push`, `Delete`, `http_request`),
/// so Codex's shell-first workflow seamlessly satisfies `coding/read-before-edit`, `coding/test-before-push`,
/// `net/secret-taint`, and World-Sync SHA-256 tracking!
/// Unified fail-closed Safe-Exec -> Universal Protocol shell classifier shared across
/// Claude Code, OpenAI Codex CLI, Cursor, and Gemini CLI hooks!
///
/// - Clean reads/writes/creates/deletes/git_push/http_request project directly into canonical
///   Universal Protocol tools (`Read`, `Edit`, `Write`, `Delete`, `git_push`, `http_request`).
/// - Clean read-only git commands and audited standard test runners (`cargo test`, `pytest`, etc.)
///   pass as `"Bash"` so verified test auto-unlock and `Bash` protocol rules work cleanly.
/// - Opaque or unsafe shell bypasses (`python -c`, `bash -c`, `sed -i`, `rm -rf`, `>`, `curl -d @.env`)
///   are **blocked fail-closed** when `enforce_safe_exec` is `true` (Pure Protocol Mode default!).
pub(crate) fn classify_shell_for_protocol(
    cmd: &str,
    base: &Path,
    workspace: &Path,
    safe_commands: &[String],
    enforce_safe_exec: bool,
) -> Result<(String, Value), String> {
    use crate::canonicalizer::CanonicalAction;
    if let Some((proj_tool, proj_input)) =
        project_codex_shell_for_protocol(cmd, base, workspace, safe_commands)
    {
        return Ok((proj_tool.to_string(), proj_input));
    }
    let action = if safe_commands.is_empty() {
        crate::safe_exec::canonicalize_shell_command(cmd, base)
    } else {
        crate::safe_exec::canonicalize_shell_command_with_allowlist(cmd, base, safe_commands)
    };
    match action {
        CanonicalAction::GitRead { .. } => {
            return Ok(("Bash".to_string(), json!({"command": cmd})));
        }
        CanonicalAction::Unknown { ref tool_name } => {
            // Recognize clean standard test runners (no pipes/chaining/--no-run) in Pure Protocol Mode!
            let defaults: Vec<String> = crate::safe_exec::STANDARD_TEST_RUNNERS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            if crate::safe_exec::match_verified_test_command(cmd, base, &defaults, safe_commands)
                .is_some()
            {
                return Ok(("Bash".to_string(), json!({"command": cmd})));
            }
            if enforce_safe_exec {
                return Err(format!(
                    "Safe-Exec blocked this command ({}).",
                    safe_reason(tool_name)
                ));
            }
            return Ok(("Bash".to_string(), json!({"command": cmd})));
        }
        _ => {}
    }
    Ok(("Bash".to_string(), json!({"command": cmd})))
}

pub(crate) fn project_codex_shell_for_protocol(
    cmd: &str,
    base: &Path,
    workspace: &Path,
    safe_commands: &[String],
) -> Option<(&'static str, Value)> {
    let action = if safe_commands.is_empty() {
        crate::safe_exec::canonicalize_shell_command(cmd, base)
    } else {
        crate::safe_exec::canonicalize_shell_command_with_allowlist(cmd, base, safe_commands)
    };
    let (tool, mut input) = project_action(action, workspace, base)?;
    let bulk = tool == "Read" && crate::safe_exec::shell_bulk_read(cmd, base);
    if bulk {
        input["bulk_read"] = json!(true);
    }
    if bulk || (tool == "Read" && crate::safe_exec::shell_metadata_only(cmd, base)) {
        input["metadata_only"] = json!(true);
    }
    Some((tool, input))
}

/// Display only. The audit event also carries the lossless JSON argument array.
pub(crate) fn argv_label(argv: &[String]) -> String {
    argv.iter()
        .map(|s| {
            if !s.is_empty()
                && s.chars()
                    .all(|c| c.is_alphanumeric() || "_+-./=:".contains(c))
            {
                s.clone()
            } else {
                format!("'{}'", s.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn classify_argv_for_protocol(
    argv: &[String],
    workspace: &Path,
    safe_commands: &[String],
    enforce: bool,
) -> Result<(String, Value), String> {
    use crate::canonicalizer::CanonicalAction;
    let action = crate::safe_exec::canonicalize_argv(argv, workspace, safe_commands);
    let label = argv_label(argv);
    if let CanonicalAction::Unknown { ref tool_name } = action {
        let defaults: Vec<_> = crate::safe_exec::STANDARD_TEST_RUNNERS
            .iter()
            .map(|s| s.to_string())
            .collect();
        if enforce
            && crate::safe_exec::match_verified_test_argv(argv, &defaults, safe_commands).is_none()
        {
            return Err(format!(
                "Safe-Exec cannot classify native arguments ({})",
                safe_reason(tool_name)
            ));
        }
    }
    let (name, mut input) = project_action(action, workspace, workspace)
        .unwrap_or_else(|| ("Bash", json!({"command":label})));
    let bulk = crate::safe_exec::bulk_read(argv, workspace);
    if bulk {
        input["bulk_read"] = json!(true);
    }
    if name == "Read" && (bulk || crate::safe_exec::metadata_only(argv)) {
        input["metadata_only"] = json!(true);
    }
    input["argvJson"] = json!(json!(argv).to_string());
    Ok((name.into(), input))
}

fn project_action(
    action: crate::canonicalizer::CanonicalAction,
    workspace: &Path,
    base: &Path,
) -> Option<(&'static str, Value)> {
    use crate::canonicalizer::CanonicalAction;
    let ws_segs = crate::canonicalizer::canonicalize_path(workspace, workspace).ok()?;
    let rel_or_abs = |segs: &[String]| -> String {
        // The protocol resolves file_path relative to the invocation cwd.
        // Keep subdirectory projections absolute until that single normalization.
        // Otherwise proxy/Cargo.toml became proxy/proxy/Cargo.toml in real Codex.
        if base == workspace && segs.len() >= ws_segs.len() && segs[..ws_segs.len()] == ws_segs[..]
        {
            segs[ws_segs.len()..].join("/")
        } else {
            format!("/{}", segs.join("/"))
        }
    };
    match action {
        CanonicalAction::FsRead { path } => {
            let p = rel_or_abs(&path);
            if p.is_empty() {
                None
            } else {
                Some(("Read", json!({"file_path": p})))
            }
        }
        CanonicalAction::FsWrite { path } => {
            Some(("Edit", json!({"file_path": rel_or_abs(&path)})))
        }
        CanonicalAction::FsCreate { path } => {
            Some(("Write", json!({"file_path": rel_or_abs(&path)})))
        }
        CanonicalAction::FsDelete { path } => {
            Some(("Delete", json!({"file_path": rel_or_abs(&path)})))
        }
        CanonicalAction::GitPush { branch, force, .. } => {
            Some(("git_push", json!({"branch": branch, "force": force})))
        }
        CanonicalAction::HttpRequest {
            host,
            method,
            has_body,
        } => Some((
            "http_request",
            json!({"host": host, "method": method, "has_body": has_body}),
        )),
        _ => None,
    }
}

fn is_codex_shell_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "Bash"
            | "Shell"
            | "Terminal"
            | "bash"
            | "run_command"
            | "exec_command"
            | "shell"
            | "shell_command"
    )
}

/// Runs as a Claude Code / Codex / Gemini `SessionStart` / `PreCompact` / `PreCompress` hook.
/// Injects the deterministic Lean 4 Ground-Truth State Snapshot immediately at startup and
/// right after context compaction so the model NEVER experiences Turn-0 post-compaction amnesia!
pub fn run_session_anchor_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    explicit_session: Option<&str>,
) -> i32 {
    let mut raw_stdin = String::new();
    let _ = std::io::stdin().read_to_string(&mut raw_stdin);
    let payload: Value = crate::strict_json::parse(raw_stdin.trim()).unwrap_or_else(|_| json!({}));

    let event_name = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("SessionStart");
    let source = payload
        .get("source")
        .or_else(|| payload.get("trigger"))
        .and_then(|v| v.as_str())
        .unwrap_or(event_name);

    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .or_else(|| payload.get("thread_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let Ok(kernel_bin) = resolve_kernel_binary(explicit_kernel, &workspace) else {
        println!("{{}}");
        return 0;
    };

    match crate::protocol::build_session_anchor_snapshot(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        source,
    ) {
        Ok(Some(snapshot)) => {
            if matches!(event_name, "PreCompact" | "PreCompress") {
                println!("{}", json!({"systemMessage": snapshot}));
            } else {
                println!(
                    "{}",
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": event_name,
                            "additionalContext": snapshot
                        }
                    })
                );
            }
        }
        _ => println!("{{}}"),
    }
    0
}

/// Runs as a Claude Code / Codex `Stop` (or `SessionEnd`) Obligation Gate hook (`$lifecycle:stop`).
///
/// Evaluates Lean 4 `obligate` rules (`theorem obligate_blocks_unfulfilled` / `obligate_bound_blocks_unfulfilled`).
/// If any obligation triggered during the session remains unfulfilled (e.g., edited code without
/// running tests, or opened browser pages not yet closed), emits `{"decision": "block", "reason": "..."}`
/// so the harness forces the agent to fulfill its obligation before terminating!
#[allow(clippy::too_many_arguments)]
pub fn run_stop_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_agent: Option<&str>,
    observe_override: bool,
    exit_code_on_deny: bool,
) -> i32 {
    let mut raw_stdin = String::new();
    let _ = std::io::stdin().read_to_string(&mut raw_stdin);
    let payload = match crate::strict_json::parse(raw_stdin.trim()) {
        Ok(v) if v.is_object() => v,
        _ => {
            println!(
                "{}",
                json!({"decision":"block","reason":"Invalid or ambiguous Stop hook JSON"})
            );
            return if exit_code_on_deny { 2 } else { 0 };
        }
    };

    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .or_else(|| payload.get("thread_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let kernel_bin = match resolve_kernel_binary(explicit_kernel, &workspace) {
        Ok(k) => k,
        Err(e) => {
            println!("{}", json!({"decision":"block","reason":e}));
            return if exit_code_on_deny { 2 } else { 0 };
        }
    };
    let is_observe = observe_override
        || crate::protocol::load_spec(&workspace, agents_md)
            .ok()
            .flatten()
            .map(|s| s.observe_mode)
            .unwrap_or(false);

    if is_observe
        && let Err(e) = crate::protocol::ensure_observable(&workspace, session_id.as_deref())
    {
        println!("{}", json!({"decision":"block", "reason":e}));
        return if exit_code_on_deny { 2 } else { 0 };
    }
    match crate::protocol::check_stop_gate(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        explicit_agent,
    ) {
        Ok(Some(dec)) if !dec.allow => {
            let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
            let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
            let reason = format!(
                "[BLOCKED by agents.lean Stop-Gate | theorem=obligate_blocks_unfulfilled]\n\
                 Unfulfilled obligation(s) [{}] prevent ending this turn (log #{}).\n\
                 Complete before stopping:\n{}",
                ids.join(", "),
                dec.seq,
                hints.join("\n")
            );
            if is_observe {
                eprintln!("[agents.lean OBSERVE MODE - STOP GATE WOULD BLOCK] {reason}");
                println!("{{}}");
                0
            } else {
                println!("{}", json!({"decision": "block", "reason": reason}));
                if exit_code_on_deny {
                    eprintln!("{reason}");
                    2
                } else {
                    0
                }
            }
        }
        Ok(_) => {
            println!("{{}}");
            0
        }
        Err(e) if !is_observe => {
            let reason = format!("[BLOCKED by agents.lean Stop-Gate | fail-closed] {e}");
            println!("{}", json!({"decision": "block", "reason": reason}));
            if exit_code_on_deny {
                eprintln!("{reason}");
                2
            } else {
                0
            }
        }
        Err(_) => {
            println!("{{}}");
            0
        }
    }
}

/// Runs as an OpenAI Codex CLI native `PreToolUse` / `PostToolUse` / `Stop` hook (`.codex/hooks.json`).
///
/// Supports:
/// - Both `PreToolUse` and `PostToolUse` events via `hook_event_name` (Zero-Daemon flock store).
/// - Codex's native `apply_patch` multi-file edits (checks EVERY added/updated/deleted/moved path).
/// - Codex's shell tools (`Bash`, `exec_command`, `shell`, `shell_command`) projected through Safe-Exec
///   into Lean 4 Universal Protocol (`Read`, `git_push`, `Delete`, `http_request`) + verified test unlock.
/// - Structured `hookSpecificOutput` JSON (`permissionDecision: "allow" | "deny"`, `additionalContext`).
#[allow(clippy::too_many_arguments)]
pub fn run_codex_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    plugins: &[String],
    explicit_audit: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_agent: Option<&str>,
    wait_approval_secs: Option<u64>,
    observe_override: bool,
    exit_code_on_deny: bool,
) -> i32 {
    let mut raw_stdin = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw_stdin) {
        return emit_deny(
            "hookInputError",
            "fail_closed_runtime",
            &format!("Failed to read Codex hook stdin: {e}"),
            None,
            None,
            "Ensure Codex CLI passes valid hook JSON on stdin.",
            exit_code_on_deny,
        );
    }

    let payload: Value = match crate::strict_json::parse(raw_stdin.trim()) {
        Ok(v) => v,
        Err(e) => {
            return emit_deny(
                "hookJsonError",
                "fail_closed_runtime",
                &format!("Invalid Codex hook JSON payload (fail-closed): {e}"),
                None,
                None,
                "Verify .codex/hooks.json configuration via 'agent-guard-proxy doctor'.",
                exit_code_on_deny,
            );
        }
    };

    let event_name = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("PreToolUse");

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("<missing>");

    let raw_input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .or_else(|| payload.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let tool_input = match raw_input {
        Value::String(ref s) => match crate::strict_json::parse(s) {
            Ok(v) if v.is_object() => v,
            _ => Value::String(s.clone()),
        },
        other => other,
    };

    let patch = if is_codex_shell_tool(tool_name) {
        tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .and_then(Value::as_str)
            .and_then(literal_patch)
            .map(|p| json!({"patch":p}))
    } else {
        None
    };
    let patch_envelope = patch.is_some();
    let patch = patch.or_else(|| {
        (tool_name == "apply_patch")
            .then(|| {
                tool_input
                    .get("command")
                    .and_then(Value::as_str)
                    .map(|p| json!({"patch":p}))
            })
            .flatten()
    });
    let (tool_name, tool_input) = match patch {
        Some(p) => ("apply_patch", p),
        None => (tool_name, tool_input),
    };
    let shell_cmd = is_codex_shell_tool(tool_name)
        .then(|| {
            tool_input
                .get("command")
                .or_else(|| tool_input.get("cmd"))
                .or_else(|| tool_input.get("CommandLine"))
                .and_then(Value::as_str)
        })
        .flatten();
    let supervised = shell_cmd.is_some() && crate::codex_exec::enabled();
    let bind_command = |input: &mut Value| {
        if supervised {
            input["codexCommandHash"] =
                json!(crate::audit::sha256_hex(shell_cmd.unwrap().as_bytes()));
        }
    };
    let patch_digest = crate::audit::sha256_hex(tool_input.to_string().as_bytes());

    let session_id: Option<String> = explicit_session.map(|s| s.to_string()).or_else(|| {
        payload
            .get("session_id")
            .or_else(|| payload.get("conversation_id"))
            .or_else(|| payload.get("thread_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let hook_cwd: Option<PathBuf> = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .or_else(|| {
            tool_input
                .get("workdir")
                .or_else(|| tool_input.get("cwd"))
                .and_then(|v| v.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => hook_cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };

    let tool_use_id = payload
        .get("tool_use_id")
        .or_else(|| payload.get("call_id"))
        .and_then(|v| v.as_str());

    // Codex can emit Bash and native apply_patch PreToolUse events for
    // one execution. The parent ID is scoped to the turn and exact patch.
    let envelope_id = payload["turn_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|turn| format!("codex-envelope:{turn}:{patch_digest}"));
    let tool_use_id = if patch_envelope {
        envelope_id.as_deref().or(tool_use_id)
    } else {
        tool_use_id
    };
    let pctx = match load_protocol_hook_context(
        &workspace,
        agents_md,
        observe_override,
        session_id.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            return emit_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check the ```agent-protocol block in AGENTS.md via 'agents-lean check'.",
                exit_code_on_deny,
            );
        }
    };
    let is_observe = pctx.is_observe;
    let safe_commands = &pctx.safe_commands;
    let base_dir = hook_cwd.as_deref().unwrap_or(workspace.as_path());

    let grouped = if supervised {
        shell_cmd.and_then(|cmd| crate::read_group::project(cmd, base_dir, &workspace))
    } else {
        None
    };

    // Context is opt-in. Even in supervised mode it contains only the
    // state, never extra operating instructions or a list of test commands.
    if matches!(event_name, "SessionStart" | "PreCompact") {
        let source = payload["source"].as_str().unwrap_or(event_name);
        let snapshot = resolve_kernel_binary(explicit_kernel, &workspace).and_then(|kb| {
            crate::protocol::build_session_anchor_snapshot(
                &workspace,
                &kb,
                agents_md,
                session_id.as_deref(),
                source,
            )
        });
        let result = match snapshot {
            Ok(Some(text)) => {
                json!({"hookSpecificOutput":{"hookEventName":event_name,"additionalContext":text}})
            }
            Ok(None) => json!({}),
            Err(err) => {
                eprintln!("[agents.lean] Cannot initialize context: {err}");
                return 2;
            }
        };
        if let Err(e) =
            crate::codex_exec::record_context(session_id.as_deref(), event_name, &result)
        {
            eprintln!("[agents.lean] Context observation failed: {e}");
            return 2;
        }
        println!("{result}");
        return 0;
    }

    // === Stop: Lean 4 Obligation Stop-Gate (`$lifecycle:stop`) ===
    if event_name == "Stop" {
        let kb = match resolve_kernel_binary(explicit_kernel, &workspace) {
            Ok(kb) => kb,
            Err(e) => {
                println!("{}", json!({"decision":"block","reason":e}));
                return if exit_code_on_deny { 2 } else { 0 };
            }
        };
        {
            match crate::protocol::check_stop_gate(
                &workspace,
                &kb,
                agents_md,
                session_id.as_deref(),
                explicit_agent,
            ) {
                Ok(Some(dec)) if !dec.allow => {
                    let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                    let mut reason = format!(
                        "[BLOCKED by agents.lean Stop-Gate | theorem=obligate_blocks_unfulfilled]\nUnfulfilled obligation(s) [{}] prevent ending this Codex turn (log #{}).",
                        ids.join(", "),
                        dec.seq
                    );
                    if pctx.spec.as_ref().is_some_and(|s| s.context_anchor) {
                        for (_, message) in &dec.violations {
                            reason.push_str(&format!("\n{message}"));
                        }
                    }
                    if is_observe {
                        eprintln!("[agents.lean OBSERVE MODE - STOP GATE WOULD BLOCK] {reason}");
                        println!("{{}}");
                        return 0;
                    }
                    if crate::codex_exec::enabled()
                        && let Err(e) =
                            crate::codex_exec::record_denied_stop(session_id.as_deref(), &ids)
                    {
                        eprintln!("Cannot report failed Stop: {e}");
                    }
                    println!("{}", json!({"decision": "block", "reason": reason}));
                    if exit_code_on_deny {
                        eprintln!("{reason}");
                        return 2;
                    }
                    return 0;
                }
                Ok(Some(dec)) if crate::codex_exec::enabled() => {
                    if let Err(e) =
                        crate::codex_exec::record_stop(session_id.as_deref(), &dec.chain_head)
                    {
                        println!("{}", json!({"decision":"block","reason":e}));
                        return if exit_code_on_deny { 2 } else { 0 };
                    }
                }
                Err(e) if !is_observe => {
                    let reason = format!("[BLOCKED by agents.lean Stop-Gate | fail-closed] {e}");
                    println!("{}", json!({"decision": "block", "reason": reason}));
                    if exit_code_on_deny {
                        eprintln!("{reason}");
                        return 2;
                    }
                    return 0;
                }
                _ => {}
            }
        }
        println!("{{}}");
        return 0;
    }

    // === PostToolUse: Commit real execution outcome + emit context_anchor / test-pass unlock ===
    if event_name == "PostToolUse" {
        let mut context_notes: Vec<String> = Vec::new();
        let raw = payload
            .get("tool_response")
            .or_else(|| payload.get("tool_result"))
            .or_else(|| payload.get("response"));
        let trusted = if supervised {
            match crate::codex_exec::exchange("post", session_id.as_deref(), tool_use_id, shell_cmd)
            {
                Ok(Some(r)) => Some(r),
                Ok(None) => return post_problem("codex", &payload, "Missing Codex event stream"),
                Err(e) => return post_problem("codex", &payload, &e),
            }
        } else {
            None
        };
        // CLI stdout can itself contain JSON, including fake success fields.
        // Never reinterpret stdout as the host's structured exit envelope.
        let resp = trusted
            .as_ref()
            .or_else(|| raw.filter(|r| !is_codex_shell_tool(tool_name) || !r.is_string()));

        {
            let kb = match resolve_kernel_binary(explicit_kernel, &workspace) {
                Ok(kb) => kb,
                Err(err) => return post_problem("codex", &payload, &err),
            };
            let mut commit_ops: Vec<(String, Value, Option<String>)> = Vec::new();
            if tool_name == "apply_patch" {
                {
                    let ops = match parse_codex_apply_patch(&tool_input) {
                        Ok(ops) => ops,
                        Err(err) => return post_problem("codex", &payload, &err),
                    };
                    for (idx, (op, path)) in ops.into_iter().enumerate() {
                        let fallback = format!(
                            "codex-patch-{}",
                            crate::audit::sha256_hex(tool_input.to_string().as_bytes())
                        );
                        let sub_id = Some(format!("{}#{idx}", tool_use_id.unwrap_or(&fallback)));
                        commit_ops.push((
                            op.to_string(),
                            json!({"file_path": path, "patchDigest": patch_digest}),
                            sub_id,
                        ));
                    }
                }
            } else if let Some(ref plan) = grouped {
                commit_ops.push((
                    "Read".to_owned(),
                    plan.clone(),
                    tool_use_id.map(str::to_owned),
                ));
            } else if is_codex_shell_tool(tool_name) {
                if let Some(cmd) = tool_input
                    .get("command")
                    .or_else(|| tool_input.get("cmd"))
                    .or_else(|| tool_input.get("CommandLine"))
                    .and_then(|v| v.as_str())
                {
                    if let Some((proj_tool, proj_input)) =
                        project_codex_shell_for_protocol(cmd, base_dir, &workspace, safe_commands)
                    {
                        commit_ops.push((
                            proj_tool.to_string(),
                            proj_input,
                            tool_use_id.map(|s| s.to_string()),
                        ));
                    } else {
                        commit_ops.push((
                            "Bash".to_string(),
                            json!({"command":cmd}),
                            tool_use_id.map(|s| s.to_string()),
                        ));
                    }
                }
            } else {
                commit_ops.push((
                    tool_name.to_string(),
                    tool_input.clone(),
                    tool_use_id.map(|s| s.to_string()),
                ));
            }

            let mut latest_anchor: Option<String> = None;
            for (op_tool, mut op_input, op_id) in commit_ops {
                bind_command(&mut op_input);
                let measured = if supervised {
                    None
                } else {
                    codex_receipt(&op_tool, &op_input, base_dir, raw)
                };
                match crate::protocol::post_commit_ex(
                    &workspace,
                    &kb,
                    agents_md,
                    session_id.as_deref(),
                    &op_tool,
                    &op_input,
                    measured.as_ref().or(resp),
                    crate::protocol::CallContext {
                        channel: if tool_name == "apply_patch" {
                            crate::protocol::Channel::Patch
                        } else {
                            crate::protocol::Channel::Hook
                        },
                        tool_use_id: op_id.as_deref(),
                        cwd: hook_cwd.as_deref(),
                        agent_id: explicit_agent,
                        wait_approval_secs: None,
                        now_ts: None,
                        observe_mode: false,
                    },
                ) {
                    Ok(Some(outcome)) => {
                        if let Some(anchor) = outcome.context_anchor {
                            latest_anchor = Some(anchor);
                        }
                    }
                    result => {
                        let reason = result
                            .err()
                            .unwrap_or_else(|| "Missing post-call reservation".into());
                        post_problem("codex", &payload, &reason);
                        return if exit_code_on_deny { 2 } else { 0 };
                    }
                }
            }
            if grouped.is_some()
                && let Some(parent) = trusted.as_ref()
                && let Err(e) = crate::read_group::confirm_ranges(
                    &workspace,
                    &kb,
                    agents_md,
                    session_id.as_deref(),
                    explicit_agent,
                    parent,
                )
            {
                return post_problem("codex", &payload, &e);
            }
            if let Some(anchor) = latest_anchor {
                context_notes.push(anchor);
            }

            if supervised && resp.is_some_and(|v| v["exit_code"] == 0 && v["executedTests"] == 0) {
                context_notes.push("[agents.lean] No executed tests confirmed. Run the complete approved suite with a visible summary.".into());
            }
            // Verified test-command auto-unlock on shell exit 0 (pure protocol fast path!)
            if is_codex_shell_tool(tool_name) && verified_test_exit(resp) {
                if let Some(cmd) = tool_input
                    .get("command")
                    .or_else(|| tool_input.get("cmd"))
                    .or_else(|| tool_input.get("CommandLine"))
                    .and_then(|v| v.as_str())
                {
                    if let Some(matched) = maybe_record_verified_test_pass(
                        &pctx,
                        &workspace,
                        &kb,
                        agents_md,
                        plugins,
                        explicit_audit,
                        session_id.as_deref(),
                        cmd,
                        base_dir,
                    ) {
                        context_notes.push(format!(
                            "[agents.lean] Verified test command '{matched}' succeeded (exit 0) -> recorded $host:test_pass."
                        ));
                    }
                }
            }
        }

        if context_notes.is_empty() || !pctx.spec.as_ref().is_some_and(|s| s.context_anchor) {
            println!("{{}}");
        } else {
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": context_notes.join("\n")
                }
            });
            println!("{out}");
        }
        return 0;
    }

    // === PreToolUse: Fail-closed Lean 4 evaluation ===
    let kernel_bin = match resolve_kernel_binary(explicit_kernel, &workspace) {
        Ok(k) => k,
        Err(e) => {
            return emit_deny(
                "kernelNotFound",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Build Lean 4 kernel with './scripts/build.sh' or set AGENT_GUARD_KERNEL.",
                exit_code_on_deny,
            );
        }
    };

    if crate::codex_exec::enabled()
        && (event_name != "PreToolUse" || (tool_name != "apply_patch" && shell_cmd.is_none()))
    {
        let _ = crate::protocol::record_rejection(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            "codexScope",
            tool_name,
        );
        return emit_deny(
            "codexScope",
            "fail_closed_runtime",
            "This supervised run accepts only a local command or a native file patch.",
            None,
            session_id.as_deref(),
            "Use a governed MCP session for other actions.",
            exit_code_on_deny,
        );
    }
    // Expand `apply_patch` into per-file operations; project shell calls for Protocol Mode.
    let fallback_patch_id = format!(
        "codex-patch-{}",
        crate::audit::sha256_hex(tool_input.to_string().as_bytes())
    );
    let mut checks: Vec<(String, Value, String, Value, Option<String>)> = if tool_name
        == "apply_patch"
    {
        match parse_codex_apply_patch(&tool_input) {
            Ok(ops) => {
                let plan = match crate::patch::plan(&tool_input, base_dir, &workspace) {
                    Ok(plan) => plan,
                    Err(error) => {
                        let _ = crate::protocol::record_rejection(
                            &workspace,
                            &kernel_bin,
                            agents_md,
                            session_id.as_deref(),
                            "patchPlan",
                            "apply_patch",
                        );
                        return emit_deny(
                            "patchPlan",
                            "fail_closed_runtime",
                            &error,
                            None,
                            session_id.as_deref(),
                            "Read the current file and supply exact patch context.",
                            exit_code_on_deny,
                        );
                    }
                };
                let base_id = tool_use_id.unwrap_or(&fallback_patch_id);
                ops.into_iter()
                    .enumerate()
                    .map(|(idx, (op, path))| {
                        let sub_id = Some(format!("{base_id}#{idx}"));
                        let input =
                            json!({"file_path": path,"patchDigest":patch_digest,"patchPlan":plan});
                        (op.to_string(), input.clone(), op.to_string(), input, sub_id)
                    })
                    .collect()
            }
            Err(e) => {
                if is_observe {
                    eprintln!("[agents.lean OBSERVE MODE] {e}");
                    let out = json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "allow"
                        }
                    });
                    println!("{out}");
                    return 0;
                }
                return emit_deny(
                    "applyPatchParseError",
                    "fail_closed_runtime",
                    &e,
                    None,
                    session_id.as_deref(),
                    "Provide a valid Codex apply_patch block containing '*** Add/Update/Delete File:' headers.",
                    exit_code_on_deny,
                );
            }
        }
    } else if let Some(plan) = grouped {
        vec![(
            "Read".into(),
            plan,
            tool_name.into(),
            tool_input.clone(),
            tool_use_id.map(str::to_owned),
        )]
    } else if is_codex_shell_tool(tool_name) {
        let enforce_proto_shell = pctx
            .spec
            .as_ref()
            .map(|s| !s.allow_raw_shell)
            .unwrap_or(false);
        let (pt, pi) = if let Some(cmd) = tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .or_else(|| tool_input.get("CommandLine"))
            .and_then(|v| v.as_str())
        {
            match classify_shell_for_protocol(
                cmd,
                base_dir,
                &workspace,
                safe_commands,
                enforce_proto_shell,
            ) {
                Ok(pair) => pair,
                Err(reason) if !is_observe => {
                    if let Err(e) = crate::protocol::record_shell_rejection(
                        &workspace,
                        &kernel_bin,
                        agents_md,
                        session_id.as_deref(),
                        cmd.as_bytes(),
                        rejection_class(cmd, &reason),
                        false,
                    ) {
                        eprintln!("Failed recording blocked command: {e}");
                    }
                    return emit_deny(
                        "safeExecBlocked",
                        "fail_closed_shell_guard",
                        &reason,
                        None,
                        session_id.as_deref(),
                        if cmd.contains("verify") && cmd.contains("--help") {
                            "Static help is available as agents-lean verify --help. Shell expansion stays disabled."
                        } else {
                            "Use one command with exactly one path per read. For several files issue separate cat or sed -n calls sequentially. Use apply_patch for one file at a time."
                        },
                        exit_code_on_deny,
                    );
                }
                Err(reason) => {
                    eprintln!("[agents.lean OBSERVE MODE - WOULD BLOCK] {reason}");
                    ("Bash".to_string(), tool_input.clone())
                }
            }
        } else {
            ("Bash".to_string(), tool_input.clone())
        };
        vec![(
            pt,
            pi,
            tool_name.to_string(),
            tool_input.clone(),
            tool_use_id.map(|s| s.to_string()),
        )]
    } else {
        vec![(
            tool_name.to_string(),
            tool_input.clone(),
            tool_name.to_string(),
            tool_input.clone(),
            tool_use_id.map(|s| s.to_string()),
        )]
    };

    if tool_name == "apply_patch" && checks.len() != 1 && crate::codex_exec::enabled() {
        // A single dispatch ticket cannot represent unrelated file actions.
        // Do not execute a batch and retroactively attest its components.
        let _ = crate::protocol::record_rejection(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            "patchScope",
            "apply_patch",
        );
        return emit_deny(
            "patchScope",
            "fail_closed_runtime",
            "Supervised patch dispatch requires one file operation per request.",
            None,
            session_id.as_deref(),
            "Submit each file change separately.",
            exit_code_on_deny,
        );
    }
    if tool_name == "apply_patch" && !patch_envelope {
        if let Some(parent) = envelope_id.as_deref() {
            for i in 0..checks.len() {
                if let Err(e) = crate::protocol::release_pending(
                    &workspace,
                    &kernel_bin,
                    agents_md,
                    session_id.as_deref(),
                    &format!("{parent}#{i}"),
                    explicit_agent,
                ) {
                    return emit_deny(
                        "patchHandoff",
                        "fail_closed_runtime",
                        &e,
                        None,
                        session_id.as_deref(),
                        "Reconcile the parent patch before retrying.",
                        exit_code_on_deny,
                    );
                }
            }
        }
    }

    // 1) Universal Protocol Engine check across every operation in this Codex tool call.
    // Track any reserved sub-operation IDs so if a later file in a multi-file `apply_patch`
    // is denied, earlier reservations are released atomically!
    let mut proto_active = false;
    let mut reserved_ids: Vec<String> = Vec::new();
    let release_all_reserved = |ids: &[String]| {
        for rid in ids {
            let _ = crate::protocol::release_pending(
                &workspace,
                &kernel_bin,
                agents_md,
                session_id.as_deref(),
                rid,
                explicit_agent,
            );
        }
    };

    for (proto_tool, proto_input, _, _, sub_id) in &mut checks {
        bind_command(proto_input);
        match crate::protocol::pre_check_codex(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            proto_tool,
            proto_input,
            crate::protocol::CallContext {
                channel: if tool_name == "apply_patch" {
                    crate::protocol::Channel::Patch
                } else {
                    crate::protocol::Channel::Hook
                },
                tool_use_id: sub_id.as_deref(),
                cwd: hook_cwd.as_deref(),
                agent_id: explicit_agent,
                wait_approval_secs,
                now_ts: None,
                observe_mode: is_observe,
            },
            patch_envelope,
        ) {
            Ok(Some(dec)) => {
                proto_active = true;
                if !dec.allow {
                    let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                    let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                    let message = format!(
                        "Protocol rule(s) [{}] not satisfied for Codex tool '{tool_name}' -> '{proto_tool}' (log #{}).",
                        ids.join(", "),
                        dec.seq
                    );
                    if is_observe && !dec.hard_deny {
                        eprintln!(
                            "[agents.lean OBSERVE MODE - WOULD BLOCK | theorem=checkFast_eq_allowed] {message}"
                        );
                        if let Some(sid) = sub_id {
                            reserved_ids.push(sid.clone());
                        }
                    } else {
                        release_all_reserved(&reserved_ids);
                        return emit_deny(
                            "protocolRuleViolated",
                            "checkFast_eq_allowed",
                            &message,
                            None,
                            session_id.as_deref(),
                            &hints.join("\n"),
                            exit_code_on_deny,
                        );
                    }
                } else if let Some(sid) = sub_id {
                    reserved_ids.push(sid.clone());
                }
            }
            Ok(None) => {}
            Err(e) if !is_observe => {
                release_all_reserved(&reserved_ids);
                return emit_deny(
                    "protocolError",
                    "fail_closed_runtime",
                    &e,
                    None,
                    session_id.as_deref(),
                    "Check the ```agent-protocol block in AGENTS.md via 'agents-lean check'.",
                    exit_code_on_deny,
                );
            }
            Err(e) => eprintln!("[agents.lean OBSERVE MODE] protocol error: {e}"),
        }
    }

    if supervised {
        if let Err(e) =
            crate::codex_exec::exchange("pre", session_id.as_deref(), tool_use_id, shell_cmd)
        {
            release_all_reserved(&reserved_ids);
            return emit_deny(
                "codexReceipt",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check the codex-exec event stream.",
                exit_code_on_deny,
            );
        }
    }
    let _ = (proto_active, &reserved_ids, explicit_audit, plugins);
    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow"
        }
    });
    println!("{out}");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_numeric_host_exit_required_for_evidence() {
        assert!(!verified_test_exit(None));
        for v in [
            json!("Exit code: 0"),
            json!({"success":true}),
            json!({"stdout":"all passed"}),
            json!({"exit_code":1}),
            json!({"exitCode":0,"is_error":true}),
            json!({"exitCode":0,"success":false}),
            json!({"exit_code":0,"interrupted":true}),
        ] {
            assert!(!verified_test_exit(Some(&v)));
        }
        assert!(verified_test_exit(Some(&json!({"exit_code":0}))));
        assert!(verified_test_exit(Some(
            &json!({"metadata":{"exitCode":0}})
        )));
    }

    #[test]
    fn test_parse_codex_apply_patch_and_shell_projection() {
        let patch = "*** Begin Patch\n\
*** Add File: src/new_mod.rs\n\
+pub fn hi() {}\n\
*** Update File: src/old.rs\n\
*** Move to: src/renamed.rs\n\
@@ -1 +1 @@\n\
-a\n\
+b\n\
*** Delete File: migrations/001.sql\n\
*** End Patch\n";
        let ops = parse_codex_apply_patch(&json!({"patch": patch})).unwrap();
        assert_eq!(
            ops,
            vec![
                ("Write", "src/new_mod.rs".to_string()),
                ("Edit", "src/old.rs".to_string()),
                ("Delete", "src/old.rs".to_string()),
                ("Write", "src/renamed.rs".to_string()),
                ("Delete", "migrations/001.sql".to_string()),
            ]
        );
        // Plain string tool_input also supported
        let ops_str = parse_codex_apply_patch(&json!(
            "*** Begin Patch\n*** Update File: README.md\n*** End Patch"
        ))
        .unwrap();
        assert_eq!(ops_str, vec![("Edit", "README.md".to_string())]);
        // Empty / invalid patch fails closed
        assert!(parse_codex_apply_patch(&json!({"patch": "not a patch"})).is_err());
        assert!(parse_codex_apply_patch(&json!({})).is_err());

        // Safe-Exec shell projection for Codex Protocol Mode
        let ws = std::env::temp_dir();
        let (t1, a1) = project_codex_shell_for_protocol("cat src/app.rs", &ws, &ws, &[]).unwrap();
        assert_eq!(t1, "Read");
        assert_eq!(a1["file_path"], "src/app.rs");

        let (t2, a2) =
            project_codex_shell_for_protocol("git push origin main", &ws, &ws, &[]).unwrap();
        assert_eq!(t2, "git_push");
        assert_eq!(a2["branch"], "main");
        assert_eq!(a2["force"], false);
    }

    #[test]
    fn subdirectory_file_actions_preserve_the_same_workspace_path() {
        use crate::canonicalizer::{CanonicalAction::*, canonicalize_path};
        let workspace = std::env::temp_dir().canonicalize().unwrap();
        let base = workspace.join("proxy");
        let path = canonicalize_path(Path::new("src/file.rs"), &base).unwrap();
        for (action, expected) in [
            (FsRead { path: path.clone() }, "Read"),
            (FsWrite { path: path.clone() }, "Edit"),
            (FsCreate { path: path.clone() }, "Write"),
            (FsDelete { path }, "Delete"),
        ] {
            let (tool, input) = project_action(action, &workspace, &base).unwrap();
            assert_eq!(tool, expected);
            let projected = crate::adapters::normalize_path_value(
                input["file_path"].as_str().unwrap(),
                &base,
                &workspace,
            )
            .unwrap();
            assert_eq!(projected, "proxy/src/file.rs");
        }
    }

    #[test]
    fn test_extract_cursor_hook_tool_mappings() {
        let (t1, a1) = extract_cursor_hook_tool(&json!({
            "hook_event_name": "beforeShellExecution",
            "command": "cat .env"
        }));
        assert_eq!(t1, "Bash");
        assert_eq!(a1["command"], "cat .env");

        let (t2, a2) = extract_cursor_hook_tool(&json!({
            "hook_event_name": "beforeReadFile",
            "file_path": "/repo/.env"
        }));
        assert_eq!(t2, "Read");
        assert_eq!(a2["file_path"], "/repo/.env");

        let (t3, a3) = extract_cursor_hook_tool(&json!({
            "hook_event_name": "beforeMCPExecution",
            "tool_name": "mcp__slack__post_message",
            "tool_input": "{\"text\":\"hi\"}"
        }));
        assert_eq!(t3, "mcp__slack__post_message");
        assert_eq!(a3["text"], "hi");
    }
}
