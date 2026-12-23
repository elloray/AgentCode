use crate::daemon::{default_audit_path, resolve_kernel_binary, DEFAULT_SESSION_ID};
use crate::kernel_client::EvalResponse;
use crate::store::FenceStore;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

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
    plugins: &[String],
    _explicit_socket: Option<&Path>,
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
            &format!("Failed to read hook stdin: {e}"),
            None,
            None,
            "Ensure the agent client passes valid PreToolUse JSON on stdin.",
            exit_code_on_deny,
        );
    }

    let payload: Value = match serde_json::from_str(raw_stdin.trim()) {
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
    let session_id: Option<String> = explicit_session
        .map(|s| s.to_string())
        .or_else(|| {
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

    let audit_path = match explicit_audit {
        Some(a) => a.to_path_buf(),
        None => match default_audit_path(&workspace) {
            Ok(a) => a,
            Err(e) => {
                return emit_deny(
                    "auditPathError",
                    "fail_closed_runtime",
                    &e,
                    None,
                    session_id.as_deref(),
                    "Verify workspace path exists.",
                    exit_code_on_deny,
                );
            }
        },
    };

    let mut store = match FenceStore::open(
        &workspace,
        &kernel_bin,
        agents_md,
        plugins,
        &audit_path,
    ) {
        Ok(s) => s.with_session(session_id.clone()).with_observe(observe_override),
        Err(e) => {
            return emit_deny(
                "fenceStoreError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check AGENTS.md syntax via 'agent-guard-proxy check-policy'.",
                exit_code_on_deny,
            );
        }
    };

    let is_observe = store.is_observe_mode();
    let has_legacy = crate::agents_md::load_policy_for_workspace(&workspace, agents_md)
        .map(|c| c.block_count > 0)
        .unwrap_or(true);

    // Universal Protocol Engine (```agent-protocol in AGENTS.md): O(1) FastState check
    // mathematically proven identical to full-log Spec (`theorem checkFast_eq_allowed`).
    let tool_use_id = payload.get("tool_use_id").and_then(|v| v.as_str());
    match crate::protocol::pre_check_ex(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        tool_name,
        &tool_input,
        crate::protocol::CallContext {
            tool_use_id,
            cwd: hook_cwd.as_deref(),
            agent_id: explicit_agent,
            wait_approval_secs,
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
                if is_observe {
                    eprintln!(
                        "[LeanAgentGuard OBSERVE MODE - WOULD BLOCK | theorem=checkFast_eq_allowed] {message}"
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
            } else if !has_legacy {
                // Pure Protocol Mode (no legacy ```agent-guard block): allow cleanly so
                // arbitrary browser/WorkAgent tools are never falsely blocked as unknown!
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
        Ok(None) => {}
        Err(e) if !is_observe => {
            return emit_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check the ```agent-protocol block in AGENTS.md via 'agent-guard-proxy check-protocol'.",
                exit_code_on_deny,
            );
        }
        Err(e) => eprintln!("[LeanAgentGuard OBSERVE MODE] protocol error: {e}"),
    }

    // Resolve relative paths in Read/Edit/Write/Bash against `payload["cwd"]` when provided,
    // while Lean 4's `guard/workspace-sandbox` strictly checks containment against `--workspace`!
    match store.eval_tool_with_cwd("hook", tool_name, &tool_input, hook_cwd.as_deref()) {
        Ok(eval) => {
            if eval.decision != "allow" && is_observe {
                if let Some(ref v) = eval.violation {
                    eprintln!(
                        "[LeanAgentGuard OBSERVE MODE - WOULD BLOCK | theorem={} | code={}] {}",
                        v.theorem, v.code, v.message
                    );
                }
                let out = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow"
                    }
                });
                println!("{out}");
                0
            } else {
                emit_hook_eval_response(&eval, session_id.as_deref(), exit_code_on_deny)
            }
        }
        Err(e) => emit_deny(
            "fenceEvalError",
            "fail_closed_runtime",
            &e,
            None,
            session_id.as_deref(),
            "Verify AGENTS.md policy via 'agent-guard-proxy doctor'.",
            exit_code_on_deny,
        ),
    }
}

/// Runs as a Claude Code `PostToolUse` hook for verified test-pass auto-unlocking.
///
/// Only when the host harness reports that a verified test command (`test_commands:` or a standard
/// test runner allowlisted in `safe_commands:`, with zero piping/chaining) completed with exit 0,
/// records trusted `HostEvent.recordTestPass` into that exact `session_id` via `FenceStore`.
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
    let Ok(payload) = serde_json::from_str::<Value>(raw_stdin.trim()) else {
        println!("{{}}");
        return 0;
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
        if let Ok(kb) = resolve_kernel_binary(explicit_kernel, &ws) {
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
            match crate::protocol::post_commit_ex(
                &ws,
                &kb,
                agents_md,
                sid.as_deref(),
                tool_name,
                &input,
                resp,
                crate::protocol::CallContext {
                    tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
                    cwd: cwd.as_deref(),
                    agent_id: explicit_agent,
                    wait_approval_secs: None,
                },
            ) {
                Ok(Some(outcome)) => {
                    if let Some(anchor) = outcome.context_anchor {
                        context_notes.push(anchor);
                    }
                }
                Ok(None) => {}
                Err(e) => eprintln!("[LeanAgentGuard] protocol commit skipped: {e}"),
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

    if !matches!(tool_name, "Bash" | "Shell" | "Terminal" | "bash" | "run_command") {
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
    if !host_tool_response_succeeded(tool_response) {
        emit_post_context(&context_notes);
        return 0;
    }

    let session_id: Option<String> = explicit_session
        .map(|s| s.to_string())
        .or_else(|| {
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
    let Ok(audit_path) = (match explicit_audit {
        Some(a) => Ok(a.to_path_buf()),
        None => default_audit_path(&workspace),
    }) else {
        emit_post_context(&context_notes);
        return 0;
    };

    let Ok(mut store) = FenceStore::open(&workspace, &kernel_bin, agents_md, plugins, &audit_path)
    else {
        emit_post_context(&context_notes);
        return 0;
    };
    store.set_session(session_id.clone());

    match store.record_test_pass_if_verified_cmd(cmd, hook_cwd.as_deref()) {
        Ok(Some((matched, resp))) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
            let _ = crate::protocol::record_host_signal(
                &workspace,
                &kernel_bin,
                agents_md,
                session_id.as_deref(),
                "test_pass",
                json!({"command": matched}),
            );
            context_notes.push(format!(
                "[LeanAgentGuard] Verified test command '{matched}' succeeded (exit 0) -> recorded HostEvent.recordTestPass + $host:test_pass."
            ));
            emit_post_context(&context_notes);
        }
        _ => {
            emit_post_context(&context_notes);
        }
    }
    0
}

/// Fail-closed check on Claude Code `PostToolUse` `tool_response` payload.
/// Only returns `true` when the host payload unambiguously indicates exit 0 / no error.
pub(crate) fn host_tool_response_succeeded(resp: Option<&Value>) -> bool {
    let Some(val) = resp else {
        return false;
    };
    if let Some(obj) = val.as_object() {
        if obj.get("is_error").and_then(|v| v.as_bool()) == Some(true)
            || obj.get("isError").and_then(|v| v.as_bool()) == Some(true)
            || obj.get("interrupted").and_then(|v| v.as_bool()) == Some(true)
            || obj.get("failed").and_then(|v| v.as_bool()) == Some(true)
            || obj.get("success").and_then(|v| v.as_bool()) == Some(false)
        {
            return false;
        }
        if let Some(err_str) = obj.get("error").and_then(|v| v.as_str()) {
            if !err_str.trim().is_empty() {
                return false;
            }
        }
        // Check any explicit numeric exit code field.
        for key in ["exit_code", "exitCode", "returnCode", "return_code", "status", "code"] {
            if let Some(code) = obj.get(key).and_then(|v| v.as_i64()) {
                return code == 0;
            }
        }
        // Claude Code standard Bash PostToolUse object (`{"stdout": "...", "stderr": "...", "interrupted": false}`):
        // verify it has stdout/stderr/interrupted fields and neither indicates a non-zero exit banner.
        let has_known_bash_fields =
            obj.contains_key("stdout") || obj.contains_key("stderr") || obj.contains_key("interrupted");
        if !has_known_bash_fields {
            return false;
        }
        for key in ["stdout", "stderr"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                if s.contains("Exit code ") && !s.contains("Exit code 0") {
                    return false;
                }
            }
        }
        return true;
    }
    false
}

fn emit_hook_eval_response(
    eval: &EvalResponse,
    session_id: Option<&str>,
    exit_code_on_deny: bool,
) -> i32 {
    if eval.decision == "allow" {
        let out = json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow"
            }
        });
        println!("{out}");
        0
    } else if let Some(v) = &eval.violation {
        emit_deny(
            &v.code,
            &v.theorem,
            &v.message,
            v.needed_approval.as_deref(),
            session_id,
            &v.repair_hint,
            exit_code_on_deny,
        )
    } else {
        emit_deny(
            "denied",
            "unknown",
            "Action denied by LeanAgentGuard.",
            None,
            session_id,
            "Review AGENTS.md policy constraints.",
            exit_code_on_deny,
        )
    }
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
            format!("\nApprove once in operator terminal:\n  agent-guard-proxy approve {sess_flag}{tag}")
        })
        .unwrap_or_default();

    let reason = format!(
        "[BLOCKED by LeanAgentGuard | theorem={theorem} | code={code}]\n\
         Reason: {message}\n\
         Repair Hint: {repair_hint}{approval_line}"
    );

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
pub fn print_claude_setup(workspace: &Path, kernel_bin: &Path) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed resolving current executable: {e}"))?;
    let exe_str = exe.display().to_string();
    let ws_str = workspace.display().to_string();
    let kernel_str = kernel_bin.display().to_string();

    let settings = json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|WebFetch|LS|Glob|Grep|mcp__.*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{exe_str} hook --workspace {ws_str} --kernel {kernel_str}")
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|WebFetch|LS|Glob|Grep|mcp__.*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{exe_str} post-hook --workspace {ws_str} --kernel {kernel_str}")
                        }
                    ]
                }
            ]
        }
    });

    println!("=== 1. Claude Code PreToolUse + PostToolUse Hooks (.claude/settings.json) ===");
    println!(
        "{}\n",
        serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?
    );

    println!("=== 2. Operator Control Commands (run in a separate terminal) ===");
    println!("  # Check live fence state (taint, readPaths, testsPassed, approvals)");
    println!("  {exe_str} status --workspace {ws_str}\n");
    println!("  # Run verified test suite & unlock protected branch pushes on exit 0");
    println!("  {exe_str} run-test --workspace {ws_str} -- cargo test\n");
    println!("  # Grant a single-use human approval token when requested by a blocked action");
    println!("  {exe_str} approve --workspace {ws_str} <APPROVAL_TAG>\n");
    println!("  # Offline SHA-256 + Lean 4 replay audit verification");
    println!("  {exe_str} verify-audit --workspace {ws_str}");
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

    if event == "beforeShellExecution"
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
        Value::String(ref s) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({})),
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

    let payload: Value = match serde_json::from_str(raw_stdin.trim()) {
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

    let session_id: Option<String> = explicit_session
        .map(|s| s.to_string())
        .or_else(|| {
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

    let audit_path = match explicit_audit {
        Some(a) => a.to_path_buf(),
        None => match default_audit_path(&workspace) {
            Ok(a) => a,
            Err(e) => {
                return emit_cursor_deny(
                    "auditPathError",
                    "fail_closed_runtime",
                    &e,
                    None,
                    session_id.as_deref(),
                    "Verify workspace path exists.",
                    exit_code_on_deny,
                );
            }
        },
    };

    let mut store = match FenceStore::open(&workspace, &kernel_bin, agents_md, plugins, &audit_path)
    {
        Ok(s) => s.with_session(session_id.clone()).with_observe(observe_override),
        Err(e) => {
            return emit_cursor_deny(
                "fenceStoreError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Run 'agent-guard-proxy doctor' to verify policy configuration.",
                exit_code_on_deny,
            );
        }
    };

    let is_observe = store.is_observe_mode();
    let cursor_event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if cursor_event.starts_with("after") {
        let resp = payload
            .get("result_json")
            .or_else(|| payload.get("tool_response"))
            .or_else(|| payload.get("output"))
            .or_else(|| payload.get("response"));
        let _ = crate::protocol::post_commit_ex(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            &tool_name,
            &tool_input,
            resp,
            crate::protocol::CallContext {
                tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
                cwd: hook_cwd.as_deref(),
                agent_id: explicit_agent,
                wait_approval_secs: None,
            },
        );
        println!("{{}}");
        return 0;
    }

    let has_legacy = crate::agents_md::load_policy_for_workspace(&workspace, agents_md)
        .map(|c| c.block_count > 0)
        .unwrap_or(true);
    match crate::protocol::pre_check_ex(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        &tool_name,
        &tool_input,
        crate::protocol::CallContext {
            tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
            cwd: hook_cwd.as_deref(),
            agent_id: explicit_agent,
            wait_approval_secs,
        },
    ) {
        Ok(Some(dec)) => {
            if !dec.allow && !is_observe {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                return emit_cursor_deny(
                    "protocolRuleViolated",
                    "checkFast_eq_allowed",
                    &format!("Protocol rule(s) [{}] not satisfied for '{tool_name}'.", ids.join(", ")),
                    None,
                    session_id.as_deref(),
                    &hints.join("\n"),
                    exit_code_on_deny,
                );
            } else if dec.allow && !has_legacy {
                println!("{}", json!({"permission": "allow"}));
                return 0;
            }
        }
        Ok(None) => {}
        Err(e) if !is_observe => {
            return emit_cursor_deny(
                "protocolError",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check ```agent-protocol via 'agent-guard-proxy check-protocol'.",
                exit_code_on_deny,
            );
        }
        Err(_) => {}
    }

    match store.eval_tool_with_cwd("cursor", &tool_name, &tool_input, hook_cwd.as_deref()) {
        Ok(eval) if eval.decision == "allow" => {
            println!("{}", json!({"permission": "allow"}));
            0
        }
        Ok(eval) if is_observe => {
            if let Some(ref v) = eval.violation {
                eprintln!(
                    "[LeanAgentGuard OBSERVE MODE - WOULD BLOCK | theorem={} | code={}] {}",
                    v.theorem, v.code, v.message
                );
            }
            println!("{}", json!({"permission": "allow"}));
            0
        }
        Ok(eval) => {
            if let Some(v) = &eval.violation {
                emit_cursor_deny(
                    &v.code,
                    &v.theorem,
                    &v.message,
                    v.needed_approval.as_deref(),
                    session_id.as_deref(),
                    &v.repair_hint,
                    exit_code_on_deny,
                )
            } else {
                emit_cursor_deny(
                    "denied",
                    "unknown",
                    "Action denied by LeanAgentGuard.",
                    None,
                    session_id.as_deref(),
                    "Review AGENTS.md constraints.",
                    exit_code_on_deny,
                )
            }
        }
        Err(e) => emit_cursor_deny(
            "fenceEvalError",
            "fail_closed_runtime",
            &e,
            None,
            session_id.as_deref(),
            "Run 'agent-guard-proxy doctor' to check policy health.",
            exit_code_on_deny,
        ),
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
        .map(|tag| format!("\nApprove once: agent-guard-proxy approve {sess_flag}{tag}"))
        .unwrap_or_default();
    let agent_msg = format!(
        "[BLOCKED by LeanAgentGuard | theorem={theorem} | code={code}]\n\
         Reason: {message}\n\
         Repair Hint: {repair_hint}{approval_line}"
    );
    let user_msg = format!("LeanAgentGuard blocked action ({code}): {message}");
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
            &format!("[BLOCKED by LeanAgentGuard] Failed reading hook stdin: {e}"),
            exit_code_on_deny,
        );
    }
    let payload: Value = match serde_json::from_str(raw_stdin.trim()) {
        Ok(v) => v,
        Err(e) => {
            return emit_gemini_deny(
                &format!("[BLOCKED by LeanAgentGuard] Invalid JSON payload (fail-closed): {e}"),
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

    let session_id: Option<String> = explicit_session
        .map(|s| s.to_string())
        .or_else(|| {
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
        Err(e) => return emit_gemini_deny(&format!("[BLOCKED by LeanAgentGuard] {e}"), exit_code_on_deny),
    };
    let audit_path = match explicit_audit {
        Some(a) => a.to_path_buf(),
        None => match default_audit_path(&workspace) {
            Ok(a) => a,
            Err(e) => return emit_gemini_deny(&format!("[BLOCKED by LeanAgentGuard] {e}"), exit_code_on_deny),
        },
    };
    let mut store = match FenceStore::open(&workspace, &kernel_bin, agents_md, plugins, &audit_path)
    {
        Ok(s) => s.with_session(session_id.clone()).with_observe(observe_override),
        Err(e) => return emit_gemini_deny(&format!("[BLOCKED by LeanAgentGuard] {e}"), exit_code_on_deny),
    };

    let is_observe = store.is_observe_mode();
    let gemini_event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if gemini_event == "AfterTool" {
        let resp = payload
            .get("tool_response")
            .or_else(|| payload.get("tool_result"))
            .or_else(|| payload.get("response"));
        let _ = crate::protocol::post_commit_ex(
            &workspace,
            &kernel_bin,
            agents_md,
            session_id.as_deref(),
            tool_name,
            &tool_input,
            resp,
            crate::protocol::CallContext {
                tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
                cwd: hook_cwd.as_deref(),
                agent_id: explicit_agent,
                wait_approval_secs: None,
            },
        );
        println!("{{}}");
        return 0;
    }

    let has_legacy = crate::agents_md::load_policy_for_workspace(&workspace, agents_md)
        .map(|c| c.block_count > 0)
        .unwrap_or(true);
    match crate::protocol::pre_check_ex(
        &workspace,
        &kernel_bin,
        agents_md,
        session_id.as_deref(),
        tool_name,
        &tool_input,
        crate::protocol::CallContext {
            tool_use_id: payload.get("tool_use_id").and_then(|v| v.as_str()),
            cwd: hook_cwd.as_deref(),
            agent_id: explicit_agent,
            wait_approval_secs,
        },
    ) {
        Ok(Some(dec)) => {
            if !dec.allow && !is_observe {
                let ids: Vec<&str> = dec.violations.iter().map(|(id, _)| id.as_str()).collect();
                let hints: Vec<&str> = dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                let reason = format!(
                    "[BLOCKED by LeanAgentGuard | theorem=checkFast_eq_allowed | code=protocolRuleViolated]\nReason: Protocol rule(s) [{}] not satisfied for '{tool_name}'.\nRepair Hint: {}",
                    ids.join(", "),
                    hints.join("\n")
                );
                return emit_gemini_deny(&reason, exit_code_on_deny);
            } else if dec.allow && !has_legacy {
                println!("{}", json!({"decision": "allow"}));
                return 0;
            }
        }
        Ok(None) => {}
        Err(e) if !is_observe => {
            return emit_gemini_deny(&format!("[BLOCKED by LeanAgentGuard] {e}"), exit_code_on_deny);
        }
        Err(_) => {}
    }

    match store.eval_tool_with_cwd("gemini", tool_name, &tool_input, hook_cwd.as_deref()) {
        Ok(eval) if eval.decision == "allow" => {
            println!("{}", json!({"decision": "allow"}));
            0
        }
        Ok(eval) if is_observe => {
            if let Some(ref v) = eval.violation {
                eprintln!(
                    "[LeanAgentGuard OBSERVE MODE - WOULD BLOCK | theorem={} | code={}] {}",
                    v.theorem, v.code, v.message
                );
            }
            println!("{}", json!({"decision": "allow"}));
            0
        }
        Ok(eval) => {
            let reason = if let Some(v) = &eval.violation {
                let approval_line = v
                    .needed_approval
                    .as_deref()
                    .map(|t| format!("\nApprove once: agent-guard-proxy approve {t}"))
                    .unwrap_or_default();
                format!(
                    "[BLOCKED by LeanAgentGuard | theorem={} | code={}]\nReason: {}\nRepair Hint: {}{approval_line}",
                    v.theorem, v.code, v.message, v.repair_hint
                )
            } else {
                "[BLOCKED by LeanAgentGuard] Action denied.".to_string()
            };
            emit_gemini_deny(&reason, exit_code_on_deny)
        }
        Err(e) => emit_gemini_deny(&format!("[BLOCKED by LeanAgentGuard] {e}"), exit_code_on_deny),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_tool_response_succeeded_fail_closed() {
        assert!(!host_tool_response_succeeded(None));
        assert!(!host_tool_response_succeeded(Some(&json!("ok"))));
        assert!(!host_tool_response_succeeded(Some(&json!({"exit_code": 1}))));
        assert!(!host_tool_response_succeeded(Some(&json!({"exitCode": 2, "stdout": "ok"}))));
        assert!(!host_tool_response_succeeded(Some(&json!({"stdout": "ok", "interrupted": true}))));
        assert!(!host_tool_response_succeeded(Some(&json!({"stdout": "ok", "is_error": true}))));
        assert!(!host_tool_response_succeeded(Some(&json!({"stderr": "Exit code 101"}))));
        assert!(!host_tool_response_succeeded(Some(&json!({}))));

        assert!(host_tool_response_succeeded(Some(&json!({"exit_code": 0, "stdout": "test result: ok"}))));
        assert!(host_tool_response_succeeded(Some(&json!({"stdout": "29 passed", "stderr": "", "interrupted": false}))));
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
