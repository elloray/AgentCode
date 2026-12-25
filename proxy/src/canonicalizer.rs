use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Strong-typed canonical action emitted by `safe_exec.rs` for shell classification
/// and projected into Universal Protocol tools (`Read`, `Edit`, `Write`, `Delete`, `git_push`, `http_request`).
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
    #[serde(rename = "unknown")]
    Unknown {
        #[serde(rename = "toolName")]
        tool_name: String,
    },
}

/// Canonicalize a user/agent-supplied path into normalized POSIX path segments.
///
/// Security properties enforced at this TCB boundary:
/// 1. Rejects NUL bytes or empty paths (fail-closed).
/// 2. Resolves relative paths against `workspace_root`.
/// 3. Resolves symlinks on the deepest existing ancestor via `std::fs::canonicalize`,
///    preventing symlink escapes out of the workspace even for not-yet-created files.
/// 4. Lexically eliminates `.` and `..` so the resulting `Vec<String>` contains only
///    normal path segments.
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

    let mut final_resolved = std::fs::canonicalize(existing).map_err(|e| {
        format!(
            "failed to canonicalize ancestor '{}': {e}",
            existing.display()
        )
    })?;

    for seg in trailing.into_iter().rev() {
        if seg == "." || seg == ".." || seg.is_empty() || seg.contains('\0') {
            return Err("invalid trailing segment".to_string());
        }
        final_resolved.push(seg);
    }

    path_to_segments(&final_resolved)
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

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("missing URL host".to_string());
    }
    if authority.contains('@') {
        return Err("userinfo in URL rejected (fail-closed)".to_string());
    }

    let host = if authority.starts_with('[') {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_relative_dot_workspace_canonicalizes_cleanly() {
        let segs = canonicalize_path(Path::new("."), Path::new(".")).unwrap();
        assert!(!segs.is_empty());
    }
}
