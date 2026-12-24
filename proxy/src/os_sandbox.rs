//! Lean-Driven OS-Level Sandbox Enforcement (`os_sandbox.rs`).
//!
//! Compiles the live Lean 4 policy & session state (`phase`, `locked_scopes`, `protected_paths`,
//! `secret_tainted`, active protocol restrictions) directly into OS kernel enforcement so child
//! processes launched via `agent-guard-proxy exec --os-sandbox -- <CMD...>` CANNOT bypass Lean's
//! decisions even if they invoke arbitrary Python/C/shell syscalls!
//!
//! Backends (zero extra Cargo dependencies):
//! - **macOS**: Apple Seatbelt via `/usr/bin/sandbox-exec -p <SBPL>` (last-match-wins subpath rules
//!   for workspace containment, protected-path immutability, explore/verify read-only mode, and
//!   `(deny network-outbound (remote ip))` when secret-tainted).
//! - **Linux**: Kernel Landlock LSM (`PR_SET_NO_NEW_PRIVS` + `landlock_create_ruleset` /
//!   `landlock_add_rule` / `landlock_restrict_self` ABI v1–v4) applied inside `pre_exec`.
//!
//! Fail-closed: if `--os-sandbox` is requested on a host where OS sandboxing fails to initialize,
//! execution is refused rather than silently running unsandboxed.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

#[derive(Debug, Clone)]
pub struct OsSandboxPolicy {
    pub workspace_root: PathBuf,
    /// Real paths where writes are allowed. Empty => strictly read-only filesystem!
    pub writable_paths: Vec<PathBuf>,
    /// Real paths explicitly blocked from writes even when inside a writable root.
    pub denied_write_paths: Vec<PathBuf>,
    /// Whether outbound IP (TCP/UDP) networking is allowed (`false` when secret-tainted).
    pub allow_network: bool,
    /// Human-readable reason summary derived from Lean 4 state.
    pub reason_summary: String,
}

fn canonicalize_best_effort(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        if let Ok(cp) = std::fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    p.to_path_buf()
}

fn join_segments(root: &Path, segs: &[String]) -> PathBuf {
    let mut p = root.to_path_buf();
    for s in segs {
        if !s.is_empty() && s != "." && s != ".." {
            p.push(s);
        }
    }
    p
}

/// Derives an OS kernel sandbox policy directly from the live Lean 4 runtime state:
/// - `fence_status`: output of `FenceStore::status()` (legacy microkernel `state`)
/// - `proto_status`: optional output of `protocol::status_summary()` (universal protocol engine)
/// - `protected_rel_paths`: workspace-relative protected path segment lists from `AGENTS.md`
pub fn derive_policy_from_lean_state(
    workspace: &Path,
    fence_status: Option<&Value>,
    proto_status: Option<&Value>,
    protected_rel_paths: &[Vec<String>],
) -> OsSandboxPolicy {
    let ws_real = canonicalize_best_effort(workspace);
    let mut reasons: Vec<String> = Vec::new();

    // 1. Extract Lean FenceStore state (phase, lockedScopes, secretTainted)
    let state = fence_status.and_then(|v| v.get("state"));
    let mut phase = state
        .and_then(|s| s.get("phase"))
        .and_then(|v| v.as_str())
        .unwrap_or("unrestricted")
        .to_string();
    let mut secret_tainted = state
        .and_then(|s| s.get("secretTainted"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let locked_scopes: Vec<Vec<String>> = state
        .and_then(|s| s.get("lockedScopes"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_array().map(|segs| {
                        segs.iter()
                            .filter_map(|s| s.as_str().map(String::from))
                            .collect::<Vec<_>>()
                    })
                })
                .filter(|v| !v.is_empty())
                .collect()
        })
        .unwrap_or_default();

    // 2. Also inspect Universal Protocol `stateSummary` (e.g., `net:secret-taint: ACTIVE(restricted)`
    //    or workflow `state=explore` / `state=plan` / `state=verify`)!
    if let Some(pstat) = proto_status {
        if let Some(summary) = pstat.get("stateSummary").and_then(|v| v.as_array()) {
            for item in summary.iter().filter_map(|x| x.as_str()) {
                let lower = item.to_ascii_lowercase();
                if lower.contains("active(restricted)")
                    && (lower.contains("secret") || lower.contains("taint") || lower.contains("net"))
                {
                    secret_tainted = true;
                }
                if lower.contains("state=explore")
                    || lower.contains("state=plan")
                    || lower.contains("state=verify")
                    || lower.contains("state=release")
                {
                    if phase == "unrestricted" {
                        if let Some((_, st)) = item.split_once("state=") {
                            phase = st.trim().to_string();
                        }
                    }
                }
            }
        }
    }

    // 3. Determine writable roots from Lean phase + lockedScopes
    let writable_paths = if matches!(phase.as_str(), "explore" | "plan" | "verify" | "release") {
        reasons.push(format!("phase={phase} => READ-ONLY filesystem"));
        Vec::new()
    } else if !locked_scopes.is_empty() {
        let scopes: Vec<PathBuf> = locked_scopes
            .iter()
            .map(|segs| canonicalize_best_effort(&join_segments(&ws_real, segs)))
            .collect();
        reasons.push(format!("locked_scopes={} path(s)", scopes.len()));
        scopes
    } else {
        reasons.push("workspace-contained writes".to_string());
        vec![ws_real.clone()]
    };

    // 4. Protected paths (always includes AGENTS.md + harness configs + ~/.agent-guard + user protect_paths)
    let mut denied_write_paths: Vec<PathBuf> = Vec::new();
    let rt_dir = canonicalize_best_effort(&crate::daemon::runtime_base_dir());
    denied_write_paths.push(rt_dir);
    let default_protected = [
        "AGENTS.md",
        ".claude",
        ".codex",
        ".cursor",
        ".gemini",
        ".git/hooks",
    ];
    for rel in default_protected {
        let p = canonicalize_best_effort(&ws_real.join(rel));
        if !denied_write_paths.contains(&p) {
            denied_write_paths.push(p);
        }
    }
    for segs in protected_rel_paths {
        if segs.is_empty() {
            continue;
        }
        let p = canonicalize_best_effort(&join_segments(&ws_real, segs));
        if !denied_write_paths.contains(&p) {
            denied_write_paths.push(p);
        }
    }

    let allow_network = !secret_tainted;
    if !allow_network {
        reasons.push("secret_tainted=true => NETWORK BLOCKED".to_string());
    }

    OsSandboxPolicy {
        workspace_root: ws_real,
        writable_paths,
        denied_write_paths,
        allow_network,
        reason_summary: reasons.join(" | "),
    }
}

/// Safely escapes a filesystem path for Apple Seatbelt SBPL string literals.
/// Rejects NUL bytes or control characters (fail-closed against SBPL injection).
pub fn escape_sbpl_path(p: &Path) -> Result<String, String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 path cannot be sandboxed fail-closed: {}", p.display()))?;
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!("control character in sandbox path rejected: {s:?}"));
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Renders an auditable Apple Seatbelt (SBPL) profile enforcing `OsSandboxPolicy`.
///
/// Remember Apple Seatbelt's rule precedence: **last matching rule wins**.
/// Order:
/// 1. `(allow default)` (reads, exec, dyld, mach IPC work reliably)
/// 2. `(deny file-write*)` (default-deny ALL writes across the entire filesystem)
/// 3. Minimal device literals (`/dev/null`, `/dev/zero`, `/dev/tty`, `/dev/dtracehelper`)
/// 4. `(allow file-write* (subpath "<writable>"))` for Lean-permitted workspace/scope roots
/// 5. `(deny file-write* (subpath "<protected>"))` AFTER workspace allow so protected paths stay immutable!
/// 6. When `!allow_network`: `(deny network-outbound (remote ip))` cuts ALL IPv4/IPv6 egress!
pub fn render_macos_sbpl(policy: &OsSandboxPolicy) -> Result<String, String> {
    let mut sbpl = String::new();
    sbpl.push_str("(version 1)\n");
    sbpl.push_str("(allow default)\n");
    sbpl.push_str("(deny file-write*)\n");
    sbpl.push_str("(allow file-write*\n");
    sbpl.push_str("  (literal \"/dev/null\")\n");
    sbpl.push_str("  (literal \"/dev/zero\")\n");
    sbpl.push_str("  (literal \"/dev/tty\")\n");
    sbpl.push_str("  (literal \"/dev/dtracehelper\"))\n");

    for wp in &policy.writable_paths {
        let esc = escape_sbpl_path(wp)?;
        sbpl.push_str(&format!("(allow file-write* (subpath \"{esc}\"))\n"));
    }

    for dp in &policy.denied_write_paths {
        let esc = escape_sbpl_path(dp)?;
        sbpl.push_str(&format!("(deny file-write* (subpath \"{esc}\"))\n"));
    }

    if !policy.allow_network {
        sbpl.push_str("(deny network-outbound (remote ip))\n");
    }

    Ok(sbpl)
}

pub fn backend_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macos-seatbelt"
    }
    #[cfg(target_os = "linux")]
    {
        "linux-landlock"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        "unsupported"
    }
}

/// Runs `cmd` inside the OS-enforced sandbox derived from live Lean 4 state (fail-closed).
pub fn run_command_sandboxed(
    cmd: &[String],
    cwd: &Path,
    policy: &OsSandboxPolicy,
) -> Result<ExitStatus, String> {
    if cmd.is_empty() {
        return Err("sandboxed command cannot be empty".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let sbpl = render_macos_sbpl(policy)?;
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.exists() {
            return Err("macOS /usr/bin/sandbox-exec unavailable (fail-closed)".to_string());
        }
        Command::new(sandbox_exec)
            .arg("-p")
            .arg(&sbpl)
            .arg("--")
            .arg(&cmd[0])
            .args(&cmd[1..])
            .current_dir(cwd)
            .status()
            .map_err(|e| format!("failed launching macOS Seatbelt sandbox: {e}"))
    }

    #[cfg(target_os = "linux")]
    {
        run_linux_landlock(cmd, cwd, policy)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (cwd, policy);
        Err("OS-level sandboxing is only implemented for macOS (Seatbelt) and Linux (Landlock) (fail-closed)".to_string())
    }
}

/// Spawns a long-lived child process (e.g. a local stdio MCP server via `proxy --os-sandbox`)
/// with piped stdin/stdout inside the OS-enforced sandbox derived from Lean 4 state!
pub fn spawn_command_sandboxed(
    cmd: &[String],
    cwd: &Path,
    policy: &OsSandboxPolicy,
) -> Result<Child, String> {
    if cmd.is_empty() {
        return Err("sandboxed MCP command cannot be empty".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let sbpl = render_macos_sbpl(policy)?;
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.exists() {
            return Err("macOS /usr/bin/sandbox-exec unavailable (fail-closed)".to_string());
        }
        Command::new(sandbox_exec)
            .arg("-p")
            .arg(&sbpl)
            .arg("--")
            .arg(&cmd[0])
            .args(&cmd[1..])
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed spawning macOS Seatbelt sandboxed child: {e}"))
    }

    #[cfg(target_os = "linux")]
    {
        spawn_linux_landlock_piped(cmd, cwd, policy)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (cwd, policy);
        Err("OS-level sandboxing is only implemented for macOS (Seatbelt) and Linux (Landlock) (fail-closed)".to_string())
    }
}

/// Directory-subtraction expansion for additive-only sandboxes (Linux Landlock LSM):
/// Given writable roots and `denied_paths` (e.g. `AGENTS.md`, `migrations/`, `.codex/`, `.git/hooks`),
/// splits any writable directory containing a denied descendant into its non-denied sibling entries
/// so Landlock enforces protected-path immutability without granting write access to protected paths!
#[allow(dead_code)]
pub fn expand_landlock_writable_excluding(
    writable_roots: &[PathBuf],
    denied_paths: &[PathBuf],
) -> Vec<PathBuf> {
    fn expand_one(dir: &Path, denied: &[PathBuf], depth: usize, out: &mut Vec<PathBuf>) {
        if denied.iter().any(|d| dir == d || dir.starts_with(d)) {
            return;
        }
        let has_denied_child = denied.iter().any(|d| d.starts_with(dir) && d != dir);
        if !has_denied_child {
            if !out.contains(&dir.to_path_buf()) {
                out.push(dir.to_path_buf());
            }
            return;
        }
        if depth > 6 || !dir.is_dir() {
            // Fail-closed: cannot safely split deeper or non-directory containing denied descendant
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let child = entry.path();
            expand_one(&child, denied, depth + 1, out);
        }
    }

    let mut out = Vec::new();
    for root in writable_roots {
        expand_one(root, denied_paths, 0, &mut out);
    }
    out
}

#[cfg(target_os = "linux")]
fn build_linux_landlock_command(
    cmd: &[String],
    cwd: &Path,
    policy: &OsSandboxPolicy,
) -> Command {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;

    // Linux Landlock LSM syscall numbers (identical on x86_64 and aarch64!)
    const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
    const SYS_LANDLOCK_ADD_RULE: i64 = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const O_PATH: i32 = 0o10000000;
    const O_CLOEXEC: i32 = 0o2000000;

    // Landlock ABI v1 filesystem write rights
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const WRITE_MASK: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;

    // Landlock ABI v4 TCP connect right
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    unsafe extern "C" {
        fn syscall(num: i64, ...) -> i64;
        fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
        fn open(path: *const i8, oflag: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    // Collect CStrings before fork so pre_exec does zero heap allocations.
    // Subtract protected paths via directory expansion so Linux Landlock NEVER exposes
    // AGENTS.md, migrations/, .claude/, .codex/, .cursor/, .gemini/, or .git/hooks for writes!
    let effective_writable =
        expand_landlock_writable_excluding(&policy.writable_paths, &policy.denied_write_paths);
    let mut allowed_cpaths: Vec<CString> = Vec::new();
    for dev in ["/dev/null", "/dev/zero", "/dev/tty"] {
        if let Ok(cs) = CString::new(dev) {
            allowed_cpaths.push(cs);
        }
    }
    for wp in &effective_writable {
        if wp.exists() {
            if let Ok(cs) = CString::new(wp.as_os_str().as_bytes()) {
                allowed_cpaths.push(cs);
            }
        }
    }
    let block_net = !policy.allow_network;

    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]).current_dir(cwd);

    unsafe {
        command.pre_exec(move || {
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Fail-closed: when network must be blocked (secret_tainted=true), REQUIRE Landlock ABI v4
            // TCP connect restriction — NEVER silently degrade to open network!
            let attr = LandlockRulesetAttr {
                handled_access_fs: WRITE_MASK,
                handled_access_net: if block_net { LANDLOCK_ACCESS_NET_CONNECT_TCP } else { 0 },
            };
            let attr_size = if block_net {
                std::mem::size_of::<LandlockRulesetAttr>()
            } else {
                std::mem::size_of::<u64>()
            };
            let ruleset_fd = syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            ) as i32;
            if ruleset_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for cpath in &allowed_cpaths {
                let fd = open(cpath.as_ptr(), O_PATH | O_CLOEXEC);
                if fd >= 0 {
                    let rule = LandlockPathBeneathAttr {
                        allowed_access: WRITE_MASK,
                        parent_fd: fd,
                    };
                    let _ = syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        &rule as *const LandlockPathBeneathAttr,
                        0u32,
                    );
                    close(fd);
                }
            }
            let rc = syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
            close(ruleset_fd);
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    command
}

#[cfg(target_os = "linux")]
fn run_linux_landlock(
    cmd: &[String],
    cwd: &Path,
    policy: &OsSandboxPolicy,
) -> Result<ExitStatus, String> {
    build_linux_landlock_command(cmd, cwd, policy)
        .status()
        .map_err(|e| format!("failed launching Linux Landlock sandbox (fail-closed): {e}"))
}

#[cfg(target_os = "linux")]
fn spawn_linux_landlock_piped(
    cmd: &[String],
    cwd: &Path,
    policy: &OsSandboxPolicy,
) -> Result<Child, String> {
    build_linux_landlock_command(cmd, cwd, policy)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed spawning Linux Landlock sandboxed child (fail-closed): {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_strict_sbpl_for_tainted_explore_and_protected_paths() {
        let ws = std::env::temp_dir();
        let fence_st = json!({
            "state": {
                "phase": "explore",
                "secretTainted": true,
                "lockedScopes": []
            }
        });
        let pol = derive_policy_from_lean_state(
            &ws,
            Some(&fence_st),
            None,
            &[vec!["migrations".to_string()]],
        );
        assert!(pol.writable_paths.is_empty());
        assert!(!pol.allow_network);
        let sbpl = render_macos_sbpl(&pol).unwrap();
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains("(deny network-outbound (remote ip))"));
        assert!(sbpl.contains("migrations"));
    }

    #[test]
    fn rejects_control_characters_in_sbpl_path() {
        let bad = Path::new("/tmp/foo\n(allow file-write*)");
        assert!(escape_sbpl_path(bad).is_err());
    }

    #[test]
    fn landlock_directory_subtraction_excludes_protected_paths() {
        let base = std::env::temp_dir().join(format!("ag-ll-sub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src")).unwrap();
        std::fs::create_dir_all(base.join("migrations")).unwrap();
        std::fs::create_dir_all(base.join(".codex")).unwrap();
        std::fs::create_dir_all(base.join(".git/hooks")).unwrap();
        std::fs::write(base.join("AGENTS.md"), "rules").unwrap();
        std::fs::write(base.join(".codex/hooks.json"), "{}").unwrap();

        let pol = derive_policy_from_lean_state(
            &base,
            None,
            None,
            &[vec!["migrations".to_string()]],
        );
        let eff = expand_landlock_writable_excluding(&pol.writable_paths, &pol.denied_write_paths);
        let src_real = canonicalize_best_effort(&base.join("src"));
        let mig_real = canonicalize_best_effort(&base.join("migrations"));
        let codex_real = canonicalize_best_effort(&base.join(".codex"));
        let ag_real = canonicalize_best_effort(&base.join("AGENTS.md"));
        assert!(eff.contains(&src_real), "src/ must stay writable: {eff:?}");
        assert!(!eff.iter().any(|p| p == &mig_real || mig_real.starts_with(p)), "migrations/ must be excluded");
        assert!(!eff.iter().any(|p| p == &codex_real || codex_real.starts_with(p)), ".codex/ must be excluded");
        assert!(!eff.iter().any(|p| p == &ag_real || ag_real.starts_with(p)), "AGENTS.md must be excluded");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_seatbelt_blocks_escape_write_and_protected_file_live() {
        let base = std::env::temp_dir().join(format!("ag-sb-unit-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("ag-sb-outside-{}.txt", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_file(&outside);
        std::fs::create_dir_all(base.join("migrations")).unwrap();
        std::fs::write(base.join("AGENTS.md"), "protected").unwrap();

        let pol = derive_policy_from_lean_state(
            &base,
            None,
            None,
            &[vec!["migrations".to_string()]],
        );

        // 1. Write inside workspace allowed
        let ok_st = run_command_sandboxed(
            &["/bin/sh".into(), "-c".into(), "echo ok > allowed.txt".into()],
            &base,
            &pol,
        )
        .unwrap();
        assert!(ok_st.success(), "expected write inside workspace to succeed");

        // 2. Write outside workspace MUST be denied by macOS kernel!
        let esc_cmd = format!("echo escape > '{}'", outside.display());
        let esc_st = run_command_sandboxed(
            &["/bin/sh".into(), "-c".into(), esc_cmd],
            &base,
            &pol,
        )
        .unwrap();
        assert!(!esc_st.success(), "expected outside write to be blocked by Seatbelt");
        assert!(!outside.exists(), "outside file must not have been created");

        // 3. Write to protected `migrations/001.sql` inside workspace MUST be denied by Seatbelt!
        let prot_st = run_command_sandboxed(
            &["/bin/sh".into(), "-c".into(), "echo hack > migrations/001.sql".into()],
            &base,
            &pol,
        )
        .unwrap();
        assert!(!prot_st.success(), "expected protected path write to be blocked by Seatbelt");
        assert!(!base.join("migrations/001.sql").exists());

        // 4. Write to `AGENTS.md` MUST be denied by Seatbelt!
        let ag_st = run_command_sandboxed(
            &["/bin/sh".into(), "-c".into(), "echo hack > AGENTS.md".into()],
            &base,
            &pol,
        )
        .unwrap();
        assert!(!ag_st.success(), "expected AGENTS.md write to be blocked by Seatbelt");

        // 5. Network-blocked policy MUST reject outbound TCP connect at OS kernel level!
        let mut net_pol = pol.clone();
        net_pol.allow_network = false;
        let net_st = run_command_sandboxed(
            &[
                "python3".into(),
                "-c".into(),
                "import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 80))".into(),
            ],
            &base,
            &net_pol,
        )
        .unwrap();
        assert!(!net_st.success(), "expected outbound TCP connect to be blocked when secret_tainted");

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_file(&outside);
    }
}
