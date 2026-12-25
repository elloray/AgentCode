use crate::audit::sha256_hex;
use crate::canonicalizer::canonicalize_path;
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_SESSION_ID: &str = "default";

// POSIX `flock` constants (identical on macOS/BSD and Linux). Zero extra Cargo dependencies.
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

pub(crate) struct FlockGuard {
    file: File,
}

impl FlockGuard {
    pub(crate) fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create directory '{}': {e}", parent.display())
                })?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(|e| format!("failed opening lock file '{}': {e}", lock_path.display()))?;
        let _ = std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o600));

        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { flock(fd, LOCK_EX) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(format!(
                "failed acquiring exclusive flock on '{}': {err}",
                lock_path.display()
            ));
        }
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            let _ = flock(fd, LOCK_UN);
        }
    }
}

/// Deterministic workspace hash (16 hex chars) for per-workspace state, lock, and log paths.
pub fn workspace_id(workspace: &Path) -> Result<String, String> {
    let segs = canonicalize_path(workspace, workspace)?;
    let canonical = format!("/{}", segs.join("/"));
    Ok(sha256_hex(canonical.as_bytes())[..16].to_string())
}

pub fn is_simulation() -> bool {
    std::env::var("AGENT_GUARD_SIMULATION").as_deref() == Ok("1")
}

pub fn runtime_base_dir() -> PathBuf {
    let dir = base_dir();
    if is_simulation() {
        dir.join("simulation")
    } else {
        dir
    }
}

fn base_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("AGENT_GUARD_HOME") {
        return PathBuf::from(custom);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".agent-guard");
    }
    PathBuf::from(".agent-guard")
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

    // 1. Sibling binary next to `agents-lean` / `agent-guard-proxy` or standard repo Cargo layout.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("agent-guard-kernel");
            if sibling.exists() {
                return Ok(sibling);
            }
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

/// A process serving tools or running project code never needs the host signing secret.
/// Filesystem access must additionally be restricted by the deployment boundary.
pub fn tool_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command
        .env_remove("AGENT_GUARD_SIGNING_KEY")
        .env_remove("AGENT_GUARD_SIGNING_KEY_FILE");
    command
}
