use crate::daemon::{
    default_audit_path, default_socket_path, resolve_kernel_binary, FenceClient, DEFAULT_SESSION_ID,
};
use crate::kernel_client::EvalResponse;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Runs as a Claude Code / Cursor `PreToolUse` hook.
///
/// Reads a single JSON event from stdin (e.g. `{"tool_name": "Edit", "tool_input": {...}, "cwd": "..."}`),
/// evaluates it against the workspace's shared Unix-socket Fence Daemon (auto-starting it if needed),
/// and prints the official `PreToolUse` `hookSpecificOutput` JSON decision.
///
/// Any malformed input, canonicalization error, or daemon communication failure FAILS CLOSED (denies).
pub fn run_pre_tool_use_hook(
    explicit_workspace: Option<&Path>,
    explicit_kernel: Option<&Path>,
    agents_md: Option<&Path>,
    plugins: &[String],
    explicit_socket: Option<&Path>,
    explicit_audit: Option<&Path>,
    explicit_session: Option<&str>,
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

    let workspace: PathBuf = match explicit_workspace {
        Some(w) => w.to_path_buf(),
        None => payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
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

    let socket_path = match explicit_socket {
        Some(s) => s.to_path_buf(),
        None => match default_socket_path(&workspace) {
            Ok(s) => s,
            Err(e) => {
                return emit_deny(
                    "socketPathError",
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

    let mut client = match FenceClient::connect_or_autostart(
        &workspace,
        &kernel_bin,
        agents_md,
        plugins,
        &socket_path,
        &audit_path,
    ) {
        Ok(c) => c.with_session(session_id.clone()),
        Err(e) => {
            return emit_deny(
                "daemonUnavailable",
                "fail_closed_runtime",
                &e,
                None,
                session_id.as_deref(),
                "Check AGENTS.md syntax via 'agent-guard-proxy check-policy' and verify daemon health.",
                exit_code_on_deny,
            );
        }
    };

    match client.eval_tool("hook", tool_name, &tool_input) {
        Ok(eval) => emit_hook_eval_response(&eval, session_id.as_deref(), exit_code_on_deny),
        Err(e) => emit_deny(
            "daemonEvalError",
            "fail_closed_runtime",
            &e,
            None,
            session_id.as_deref(),
            "Verify LeanAgentGuard daemon health.",
            exit_code_on_deny,
        ),
    }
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
            ]
        }
    });

    println!("=== 1. Claude Code PreToolUse Hook (.claude/settings.json) ===");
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
