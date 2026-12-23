use crate::audit::sha256_hex;
use crate::canonicalizer::canonicalize_path;
use std::path::{Path, PathBuf};

pub const DEFAULT_SESSION_ID: &str = "default";

/// Deterministic workspace hash (16 hex chars) for per-workspace state, lock, and audit paths.
pub fn workspace_id(workspace: &Path) -> Result<String, String> {
    let segs = canonicalize_path(workspace, workspace)?;
    let canonical = format!("/{}", segs.join("/"));
    Ok(sha256_hex(canonical.as_bytes())[..16].to_string())
}

pub fn runtime_base_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("AGENT_GUARD_HOME") {
        return PathBuf::from(custom);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".agent-guard");
    }
    PathBuf::from(".agent-guard")
}

/// Legacy Unix socket path (kept only for cleaning up stale sockets from pre-v1.2 daemon installs).
pub fn default_socket_path(workspace: &Path) -> Result<PathBuf, String> {
    let id = workspace_id(workspace)?;
    Ok(runtime_base_dir().join("run").join(format!("{id}.sock")))
}

pub fn default_audit_path(workspace: &Path) -> Result<PathBuf, String> {
    let id = workspace_id(workspace)?;
    Ok(runtime_base_dir()
        .join("audit")
        .join(format!("{id}.jsonl")))
}

/// Computes the audit log file path for a specific `session_id` derived from `base_audit_path`.
/// `"default"` uses `base_audit_path` verbatim; any other session gets an isolated sibling file.
pub fn audit_path_for_session(base_audit_path: &Path, session_id: &str) -> PathBuf {
    if session_id.is_empty() || session_id == DEFAULT_SESSION_ID {
        return base_audit_path.to_path_buf();
    }
    let sid_hash = &sha256_hex(session_id.as_bytes())[..12];
    let stem = base_audit_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audit");
    let file_name = format!("{stem}-s-{sid_hash}.jsonl");
    match base_audit_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

/// Auto-discover `agent-guard-kernel` so users rarely have to pass `--kernel` manually.
pub fn resolve_kernel_binary(explicit: Option<&Path>, workspace: &Path) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "specified Lean 4 kernel '{}' does not exist",
            p.display()
        ));
    }

    if let Ok(env_p) = std::env::var("AGENT_GUARD_KERNEL") {
        let p = PathBuf::from(env_p);
        if p.exists() {
            return Ok(p);
        }
    }

    // 1. Sibling binary next to `agent-guard-proxy` or standard repo Cargo layout.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("agent-guard-kernel");
            if sibling.exists() {
                return Ok(sibling);
            }
            // <repo>/proxy/target/release/agent-guard-proxy -> <repo>/kernel/.lake/build/bin/agent-guard-kernel
            let repo_candidate = dir
                .join("..")
                .join("..")
                .join("..")
                .join("kernel")
                .join(".lake")
                .join("build")
                .join("bin")
                .join("agent-guard-kernel");
            if repo_candidate.exists() {
                return Ok(std::fs::canonicalize(&repo_candidate).unwrap_or(repo_candidate));
            }
        }
    }

    // 2. Inside workspace repo build directory.
    let ws_candidate = workspace
        .join("kernel")
        .join(".lake")
        .join("build")
        .join("bin")
        .join("agent-guard-kernel");
    if ws_candidate.exists() {
        return Ok(ws_candidate);
    }

    // 3. Search PATH.
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("agent-guard-kernel");
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }

    Err(
        "could not locate 'agent-guard-kernel' binary. Pass --kernel <PATH>, set AGENT_GUARD_KERNEL, \
         or build via './scripts/build.sh'."
            .to_string(),
    )
}
