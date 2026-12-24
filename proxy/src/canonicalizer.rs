use crate::safe_exec::{canonicalize_shell_command, canonicalize_shell_command_with_allowlist};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

/// Strong-typed canonical action passed across the TCB boundary to the Lean 4 kernel.
/// Every variant mirrors `AgentGuard.AgentAction` in `kernel/AgentGuard/Types.lean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum CanonicalAction {
    #[serde(rename = "fsRead")]
    FsRead { path: Vec<String> },
    #[serde(rename = "fsWrite")]
    FsWrite { path: Vec<String> },
    #[serde(rename = "fsCreate")]
    FsCreate { path: Vec<String> },
    #[serde(rename = "fsDelete")]
    FsDelete { path: Vec<String> },
    #[serde(rename = "gitRead")]
    GitRead { repo: Vec<String>, op: String },
    #[serde(rename = "gitPush")]
    GitPush {
        repo: Vec<String>,
        branch: String,
        force: bool,
    },
    #[serde(rename = "httpRequest")]
    HttpRequest {
        host: String,
        method: String,
        #[serde(rename = "hasBody")]
        has_body: bool,
    },
    #[serde(rename = "sqlQuery")]
    SqlQuery { table: String, destructive: bool },
    #[serde(rename = "mcpTool")]
    McpTool {
        server: String,
        tool: String,
        capability: String,
    },
    #[serde(rename = "unknown")]
    Unknown {
        #[serde(rename = "toolName")]
        tool_name: String,
    },
}

/// Declarative third-party MCP tool capability mapping (`tool_capabilities:` in AGENTS.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCapabilityRule {
    pub pattern: String,
    pub capability: String,
}

/// Declarative per-action session quota (`action_quotas:` in AGENTS.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionQuotaSpec {
    pub id: String,
    pub action: String,
    pub max_count: u64,
}

/// Declarative Past-LTL prerequisite (`prerequisites:` in AGENTS.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrerequisiteSpec {
    pub id: String,
    pub target_action: String,
    pub require_milestone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_by: Option<String>,
}

/// Layer-2 declarative custom rule condition mirrored in `AgentGuard.RuleCondition`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleConditionSpec {
    pub action: String,
    pub path_prefix: Option<Vec<String>>,
    pub path_ext: Option<String>,
    pub branch: Option<String>,
    pub branch_prefix: Option<String>,
    pub force_push: Option<bool>,
    pub host: Option<String>,
    pub http_method: Option<String>,
    pub table: Option<String>,
    pub table_prefix: Option<String>,
    pub sql_destructive: Option<bool>,
    pub state_tainted: Option<bool>,
    pub state_tests_passed: Option<bool>,
    pub min_step_count: Option<u64>,
}

/// Layer-2 user-defined custom rule mirrored in `AgentGuard.CustomRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleSpec {
    pub id: String,
    pub condition: RuleConditionSpec,
    pub effect: String,
    pub message: String,
    pub hint: String,
}

/// Policy specification compiled from `AGENTS.md` (official `extends` presets + overrides +
/// Layer-2 `customRules`) and resolved inside the Lean 4 kernel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConfig {
    pub workspace_root: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    pub secret_names: Vec<String>,
    pub protected_paths: Vec<Vec<String>>,
    pub protected_branches: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub require_tests_before_push: Option<bool>,
    pub require_read_before_write: Option<bool>,
    pub max_steps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_modified_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_consecutive_same_file_writes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_phase: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub initial_locked_scopes: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_exempt_exts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_quotas: Vec<ActionQuotaSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<PrerequisiteSpec>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRuleSpec>,
}

impl PolicyConfig {
    pub fn default_for_workspace(workspace: &Path) -> Result<Self, String> {
        let root_segments = canonicalize_path(workspace, workspace)?;
        Ok(Self {
            workspace_root: root_segments,
            extends: vec![],
            secret_names: vec![
                ".env".into(),
                ".env.local".into(),
                ".env.production".into(),
                ".env.development".into(),
                "id_rsa".into(),
                "id_ed25519".into(),
                "credentials.json".into(),
                "secrets.json".into(),
                ".npmrc".into(),
                ".pypirc".into(),
                ".aws".into(),
                ".ssh".into(),
            ],
            protected_paths: vec![],
            protected_branches: vec!["main".into(), "master".into(), "production".into()],
            allowed_hosts: vec!["api.github.com".into(), "docs.rs".into()],
            require_tests_before_push: Some(true),
            require_read_before_write: Some(false),
            max_steps: Some(100),
            max_modified_files: None,
            max_consecutive_same_file_writes: None,
            initial_phase: None,
            initial_locked_scopes: vec![],
            use_plugins: vec![],
            test_exempt_exts: vec![],
            action_quotas: vec![],
            prerequisites: vec![],
            custom_rules: vec![],
        })
    }
}

/// Canonicalize a user/agent-supplied path into normalized POSIX path segments.
///
/// Security properties enforced at this TCB boundary:
/// 1. Rejects NUL bytes or empty paths (fail-closed).
/// 2. Resolves relative paths against `workspace_root`.
/// 3. Resolves symlinks on the deepest existing ancestor via `std::fs::canonicalize`,
///    preventing symlink escapes out of the workspace even for not-yet-created files.
/// 4. Lexically eliminates `.` and `..` so the resulting `Vec<String>` contains only
///    normal path segments matching Lean's `List String` prefix semantics.
pub fn canonicalize_path(raw: &Path, workspace_root: &Path) -> Result<Vec<String>, String> {
    let raw_str = raw
        .to_str()
        .ok_or_else(|| "non-UTF8 path rejected (fail-closed)".to_string())?;
    if raw_str.is_empty() || raw_str.contains('\0') {
        return Err("empty or NUL-containing path rejected (fail-closed)".to_string());
    }

    let base = if raw.is_absolute() {
        raw.to_path_buf()
    } else if workspace_root.is_absolute() {
        workspace_root.join(raw)
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| format!("failed resolving current directory: {e}"))?;
        cwd.join(workspace_root).join(raw)
    };

    // Resolve components left-to-right, expanding existing symlinks BEFORE applying `..`
    // so `symlink_to_etc/../shadow` cannot fool lexical normalization!
    let mut resolved = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::RootDir => resolved.push(Path::new("/")),
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
                    if meta.file_type().is_symlink() && !resolved.exists() {
                        return Err(format!(
                            "dangling symlink '{}' before '..' rejected (fail-closed)",
                            resolved.display()
                        ));
                    }
                    if resolved.exists() {
                        resolved = std::fs::canonicalize(&resolved).map_err(|e| {
                            format!("failed to canonicalize '{}': {e}", resolved.display())
                        })?;
                    }
                }
                resolved.pop();
            }
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| "non-UTF8 path segment".to_string())?;
                if s_str.contains('\0') {
                    return Err("NUL in path segment".to_string());
                }
                resolved.push(s_str);
            }
        }
    }

    // Walk upward until we find the deepest existing ancestor to resolve symlinks via OS `realpath`.
    let mut existing = resolved.as_path();
    let mut trailing: Vec<String> = Vec::new();
    while !existing.exists() {
        if let Ok(meta) = std::fs::symlink_metadata(existing) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "dangling symlink '{}' rejected (fail-closed)",
                    existing.display()
                ));
            }
        }
        let name = existing
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "cannot resolve non-existent root path".to_string())?;
        trailing.push(name.to_string());
        existing = existing
            .parent()
            .ok_or_else(|| "path has no existing ancestor".to_string())?;
    }

    let mut final_resolved = std::fs::canonicalize(existing)
        .map_err(|e| format!("failed to canonicalize ancestor '{}': {e}", existing.display()))?;

    for seg in trailing.into_iter().rev() {
        if seg == "." || seg == ".." || seg.is_empty() || seg.contains('\0') {
            return Err("invalid trailing segment".to_string());
        }
        final_resolved.push(seg);
    }

    path_to_segments(&final_resolved)
}

#[allow(dead_code)]
fn lexical_normalize(path: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push(Path::new("/")),
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Popping at root stays at root (standard POSIX semantics), never leaves `..`.
                out.pop();
            }
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| "non-UTF8 path segment".to_string())?;
                if s_str.contains('\0') {
                    return Err("NUL in path segment".to_string());
                }
                out.push(s_str);
            }
        }
    }
    Ok(out)
}

fn path_to_segments(path: &Path) -> Result<Vec<String>, String> {
    let mut segs = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| "non-UTF8 canonical segment".to_string())?;
                if s_str.is_empty() || s_str == "." || s_str == ".." {
                    return Err("illegal canonical segment".to_string());
                }
                segs.push(s_str.to_string());
            }
            _ => return Err("unexpected non-canonical path component".to_string()),
        }
    }
    Ok(segs)
}

/// Strictly extract lowercase host from an HTTP(S) URL.
/// Rejects malformed URLs, embedded credentials (`user@host`), non-http(s) schemes, or whitespace.
pub fn extract_http_host(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("malformed URL with whitespace/control chars".to_string());
    }

    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err("only http:// and https:// schemes are allowed".to_string());
    };

    // Authority ends at first '/', '?', or '#'.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("missing URL host".to_string());
    }
    // Reject userinfo (`user:pass@host`) to prevent host-confusion bypasses.
    if authority.contains('@') {
        return Err("userinfo in URL rejected (fail-closed)".to_string());
    }

    let host = if authority.starts_with('[') {
        // IPv6 literal
        let end = authority
            .find(']')
            .ok_or_else(|| "unclosed IPv6 literal".to_string())?;
        &authority[1..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };

    if host.is_empty() {
        return Err("empty host".to_string());
    }

    Ok(host.to_ascii_lowercase())
}

/// Fail-closed SQL classifier: strips SQL comments, rejects multi-statement queries as destructive,
/// and distinguishes pure read-only `SELECT` from any write/DDL/admin statement.
pub fn classify_sql(sql: &str) -> (String, bool) {
    let cleaned = strip_sql_comments(sql);
    let trimmed = cleaned.trim().trim_end_matches(';').trim();

    // Multi-statement query (contains another `;`) is conservatively marked destructive.
    let multi_stmt = trimmed.contains(';');

    let tokens: Vec<String> = trimmed
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',' || c == ';')
        .filter(|t| !t.is_empty())
        .map(|t| t.trim_matches(['"', '\'', '`']).to_ascii_lowercase())
        .collect();

    if tokens.is_empty() {
        return ("unknown".to_string(), true);
    }

    let first = tokens[0].as_str();
    let destructive_keywords = [
        "drop", "delete", "truncate", "alter", "update", "insert", "replace", "create", "grant",
        "revoke", "attach", "detach", "pragma", "copy", "call", "exec", "execute",
    ];

    let has_destructive_kw = tokens
        .iter()
        .any(|t| destructive_keywords.contains(&t.as_str()));

    let is_pure_select = (first == "select" || first == "explain") && !multi_stmt && !has_destructive_kw;
    let destructive = !is_pure_select;

    // Best-effort extract target table after FROM / INTO / TABLE / UPDATE.
    let table = tokens
        .windows(2)
        .find_map(|w| match w[0].as_str() {
            "from" | "into" | "table" | "update" => Some(w[1].clone()),
            _ => None,
        })
        .unwrap_or_else(|| "unknown".to_string());

    (table, destructive)
}

fn strip_sql_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Project an incoming MCP `tools/call` (`name`, `arguments`) into a canonical typed `CanonicalAction`.
/// Anything unrecognized or missing required fields fails closed to `CanonicalAction::Unknown`.
pub fn canonicalize_mcp_tool_call(
    tool_name: &str,
    arguments: &Value,
    workspace_root: &Path,
) -> CanonicalAction {
    canonicalize_mcp_tool_call_full(tool_name, arguments, workspace_root, &[], &[])
}

/// Full canonicalizer supporting both Safe-Exec `safe_commands` AND declared third-party MCP
/// `tool_capabilities` (`readOnly | localMutate | externalNetwork | privileged`).
pub fn canonicalize_mcp_tool_call_full(
    tool_name: &str,
    arguments: &Value,
    workspace_root: &Path,
    safe_commands: &[String],
    tool_capabilities: &[ToolCapabilityRule],
) -> CanonicalAction {
    let args = match arguments.as_object() {
        Some(obj) => obj,
        None => {
            return CanonicalAction::Unknown {
                tool_name: tool_name.to_string(),
            }
        }
    };

    let get_str = |keys: &[&str]| -> Option<&str> {
        keys.iter()
            .find_map(|k| args.get(*k).and_then(|v| v.as_str()))
    };

    match tool_name {
        // Filesystem Read (MCP + Claude Code / Cursor built-in tools)
        "fs_read" | "read_file" | "read_text_file" | "list_directory" | "Read" | "View"
        | "LS" | "Glob" | "Grep" | "directory_tree" | "get_file_info" => {
            let raw = match get_str(&["path", "file_path", "target", "directory"]) {
                Some(p) => p,
                None if matches!(tool_name, "LS" | "Glob" | "Grep") => ".",
                None => {
                    return CanonicalAction::Unknown {
                        tool_name: tool_name.to_string(),
                    };
                }
            };
            match canonicalize_path(Path::new(raw), workspace_root) {
                Ok(path) => CanonicalAction::FsRead { path },
                Err(_) => CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:invalid_path"),
                },
            }
        }

        // Filesystem Write / Edit / Create (distinguishes overwriting existing file vs creating brand-new file!)
        "fs_write" | "write_file" | "edit_file" | "create_file" | "create_directory"
        | "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            let Some(raw) = get_str(&["path", "file_path", "target", "notebook_path"]) else {
                return CanonicalAction::Unknown {
                    tool_name: tool_name.to_string(),
                };
            };
            match canonicalize_path(Path::new(raw), workspace_root) {
                Ok(path) => {
                    let abs_fs_path = PathBuf::from(format!("/{}", path.join("/")));
                    if abs_fs_path.exists() {
                        CanonicalAction::FsWrite { path }
                    } else {
                        CanonicalAction::FsCreate { path }
                    }
                }
                Err(_) => CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:invalid_path"),
                },
            }
        }

        // Filesystem Delete
        "fs_delete" | "delete_file" | "remove_file" | "Delete" => {
            let Some(raw) = get_str(&["path", "file_path", "target"]) else {
                return CanonicalAction::Unknown {
                    tool_name: tool_name.to_string(),
                };
            };
            match canonicalize_path(Path::new(raw), workspace_root) {
                Ok(path) => CanonicalAction::FsDelete { path },
                Err(_) => CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:invalid_path"),
                },
            }
        }

        // Built-in Shell / Bash tools (Claude Code / Cursor / Gemini / OpenAI Codex CLI)
        // -> strictly routed through Safe-Exec fail-closed parser!
        "Bash" | "Shell" | "Terminal" | "bash" | "run_command" | "exec_command" | "shell"
        | "shell_command" => {
            let Some(cmd) = get_str(&["command", "cmd", "CommandLine"]) else {
                return CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:missing_command"),
                };
            };
            if safe_commands.is_empty() {
                canonicalize_shell_command(cmd, workspace_root)
            } else {
                canonicalize_shell_command_with_allowlist(cmd, workspace_root, safe_commands)
            }
        }

        // Git Read
        "git_status" | "git_diff" | "git_log" => {
            let repo_raw = get_str(&["repo", "path", "cwd"]).unwrap_or(".");
            match canonicalize_path(Path::new(repo_raw), workspace_root) {
                Ok(repo) => CanonicalAction::GitRead {
                    repo,
                    op: tool_name.to_string(),
                },
                Err(_) => CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:invalid_repo"),
                },
            }
        }

        // Git Push
        "git_push" => {
            let repo_raw = get_str(&["repo", "path", "cwd"]).unwrap_or(".");
            let Some(branch) = get_str(&["branch", "ref"]) else {
                return CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:missing_branch"),
                };
            };
            let force = args
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match canonicalize_path(Path::new(repo_raw), workspace_root) {
                Ok(repo) => CanonicalAction::GitPush {
                    repo,
                    branch: branch.to_string(),
                    force,
                },
                Err(_) => CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:invalid_repo"),
                },
            }
        }

        // HTTP / Fetch (MCP + Claude Code built-in WebFetch)
        "http_fetch" | "http_request" | "fetch" | "web_fetch" | "WebFetch" | "Fetch" => {
            let Some(url) = get_str(&["url", "uri"]) else {
                return CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:missing_url"),
                };
            };
            let method = get_str(&["method"])
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let has_body = args
                .get("body")
                .map(|v| !v.is_null() && v.as_str() != Some(""))
                .unwrap_or(false)
                || args.get("data").is_some();

            match extract_http_host(url) {
                Ok(host) => CanonicalAction::HttpRequest {
                    host,
                    method,
                    has_body,
                },
                Err(_) => CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:invalid_url"),
                },
            }
        }

        // SQL Query (MCP Postgres / SQLite / Generic DB)
        "sql_query" | "db_query" | "query" | "read_query" | "write_query" | "execute_sql" => {
            let Some(sql) = get_str(&["sql", "query"]) else {
                return CanonicalAction::Unknown {
                    tool_name: format!("{tool_name}:missing_sql"),
                };
            };
            let (table, destructive) = classify_sql(sql);
            CanonicalAction::SqlQuery { table, destructive }
        }

        // Declared third-party MCP tools (or fail-closed Unknown if undeclared!)
        other => {
            for rule in tool_capabilities {
                let matched = if let Some(prefix) = rule.pattern.strip_suffix('*') {
                    other.starts_with(prefix)
                } else {
                    other == rule.pattern
                };
                if matched {
                    let (server, tool) = parse_mcp_server_and_tool(other);
                    return CanonicalAction::McpTool {
                        server,
                        tool,
                        capability: rule.capability.clone(),
                    };
                }
            }
            CanonicalAction::Unknown {
                tool_name: other.to_string(),
            }
        }
    }
}

fn parse_mcp_server_and_tool(raw: &str) -> (String, String) {
    if let Some(rest) = raw.strip_prefix("mcp__") {
        if let Some((srv, tool)) = rest.split_once("__") {
            return (srv.to_string(), tool.to_string());
        }
    }
    if let Some((srv, tool)) = raw.split_once(':') {
        return (srv.to_string(), tool.to_string());
    }
    ("custom".to_string(), raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_extract_http_host_rejects_userinfo_trick() {
        assert_eq!(
            extract_http_host("https://API.GitHub.com:443/repos").unwrap(),
            "api.github.com"
        );
        assert!(extract_http_host("https://api.github.com@evil.com/leak").is_err());
        assert!(extract_http_host("file:///etc/passwd").is_err());
    }

    #[test]
    fn test_classify_sql_handles_comments_and_multistmt() {
        assert_eq!(
            classify_sql("SELECT * FROM users WHERE id = 1"),
            ("users".to_string(), false)
        );
        assert_eq!(
            classify_sql("SELECT 1 FROM users; DROP TABLE users;"),
            ("users".to_string(), true)
        );
        assert_eq!(
            classify_sql("/* harmless */ DELETE FROM orders"),
            ("orders".to_string(), true)
        );
    }

    #[test]
    fn test_unknown_tool_fails_closed() {
        let ws = Path::new("/tmp");
        let act = canonicalize_mcp_tool_call("bash_exec", &json!({"cmd": "rm -rf /"}), ws);
        assert_eq!(
            act,
            CanonicalAction::Unknown {
                tool_name: "bash_exec".to_string()
            }
        );
    }

    #[test]
    fn test_relative_dot_workspace_canonicalizes_cleanly() {
        let segs = canonicalize_path(Path::new("."), Path::new(".")).unwrap();
        assert!(!segs.is_empty());
    }
}
