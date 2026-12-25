//! Read-only Codex inventory. A config file alone cannot establish host trust.
use crate::cli_ux::shell_path;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Resolve the same CLI for discovery and execution. An explicit selection
/// always wins. A broken package-manager shim must not hide a working
/// desktop installation on a first launch.
pub(crate) fn launcher() -> Result<Command, String> {
    static CLI: std::sync::OnceLock<Result<std::ffi::OsString, String>> =
        std::sync::OnceLock::new();
    let selected = CLI.get_or_init(|| {
        if let Some(path) = std::env::var_os("CODEX_BIN") {
            if path.is_empty() {
                return Err("CODEX_BIN is empty".into());
            }
            return Ok(path);
        }
        let mut paths = Vec::new();
        if let Some(path) = std::env::var_os("PATH")
            && let Some(candidate) = std::env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .map(|dir| dir.join("codex"))
                .find(|file| file.is_file())
        {
            paths.push(candidate);
        }
        #[cfg(target_os = "macos")]
        paths.push(std::path::PathBuf::from(
            "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
        ));
        for (index, path) in paths.iter().enumerate() {
            if !path.is_file() {
                continue;
            }
            let mut probe = Command::new(path);
            probe
                .env_remove("AGENT_GUARD_SIGNING_KEY")
                .env_remove("AGENT_GUARD_SIGNING_KEY_FILE")
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let Ok(mut child) = probe.spawn() else {
                continue;
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) if status.success() => {
                        if index > 0 {
                            eprintln!(
                                "[agents.lean] The first Codex launcher was unavailable. Using {}.",
                                path.display()
                            );
                        }
                        return Ok(path.clone().into_os_string());
                    }
                    Ok(Some(_)) => break,
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        Err("No working Codex CLI. Set CODEX_BIN to the installed, signed-in executable.".into())
    });
    selected.as_ref().map(Command::new).map_err(Clone::clone)
}

pub fn check_codex(workspace: &Path, kernel: &Path) -> Result<(), String> {
    inspect_codex(workspace, kernel, &[], None, false)?;
    println!(
        "[OK  ] Codex confirmed 5 enabled, trusted project hooks. Use a real task log to confirm execution."
    );
    Ok(())
}

// Empty TOML tables merge with user and project configuration. Explicitly
// disable each inherited service, then ask a second host for its effective
// inventory. Never persist these overrides or log the server definitions.
fn inherited_servers(config: &Value) -> Result<Vec<String>, String> {
    for name in ["apps", "plugins", "multi_agent"] {
        if config["features"][name] != false {
            return Err(format!(
                "Codex feature {name} is not disabled for this coding run"
            ));
        }
    }
    let sandbox = &config["sandbox_workspace_write"];
    if sandbox["network_access"] != false
        || !sandbox["writable_roots"]
            .as_array()
            .is_some_and(|roots| roots.is_empty())
    {
        return Err("Codex did not confirm local-only workspace writes".into());
    }
    let servers = config["mcp_servers"]
        .as_object()
        .ok_or("Missing effective Codex MCP inventory")?;
    let mut keys = Vec::new();
    for (name, server) in servers {
        if server["enabled"] == false {
            continue;
        }
        if name.is_empty() || name.chars().any(char::is_control) || !server.is_object() {
            return Err("Invalid inherited Codex MCP configuration".into());
        }
        keys.push(format!("{}={{enabled=false}}", json!(name)));
    }
    Ok(keys)
}

pub fn coding_overrides(
    workspace: &Path,
    kernel: &Path,
    overrides: &[String],
    home: Option<&Path>,
) -> Result<Vec<String>, String> {
    let mut flags = Vec::new();
    for setting in [
        "features.apps=false",
        "features.plugins=false",
        "features.multi_agent=false",
        "sandbox_workspace_write.network_access=false",
        "sandbox_workspace_write.writable_roots=[]",
    ] {
        flags.extend(["-c".to_owned(), setting.to_owned()]);
    }
    if let Some(home) = home {
        // Both discovery passes run in the same private CLI home.
        std::fs::create_dir(home).map_err(|e| e.to_string())?;
    }
    let inspect = |flags: &[String]| {
        let options: Vec<_> = overrides.iter().chain(flags.iter()).cloned().collect();
        inspect_codex(workspace, kernel, &options, home, true)
    };
    let keys = inspect(&flags)?;
    if !keys.is_empty() {
        flags.extend([
            "-c".to_owned(),
            format!("mcp_servers={{{}}}", keys.join(",")),
        ]);
        if !inspect(&flags)?.is_empty() {
            return Err(
                "Codex still exposes unguarded MCP services. Use a separate governed MCP session."
                    .into(),
            );
        }
    }
    eprintln!(
        "[agents.lean] Local coding scope confirmed. {} inherited MCP services disabled for this run.",
        keys.len()
    );
    Ok(flags)
}

pub(crate) fn inventory(
    workspace: &Path,
    overrides: &[String],
    home: Option<&Path>,
    need_config: bool,
) -> Result<(Value, Value), String> {
    let ws = workspace.canonicalize().map_err(|e| e.to_string())?;
    let mut cmd = launcher()?;
    if let Some(home) = home {
        cmd.env("CODEX_HOME", home);
    }
    let mut child = cmd
        .args(["app-server", "--listen", "stdio://"])
        .args(overrides)
        .current_dir(&ws)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_remove("AGENT_GUARD_SIGNING_KEY")
        .env_remove("AGENT_GUARD_SIGNING_KEY_FILE")
        .spawn()
        .map_err(|e| format!("Codex app-server unavailable: {e}"))?;
    let mut input = child.stdin.take().ok_or("Codex stdin missing")?;
    let output = child.stdout.take().ok_or("Codex stdout missing")?;
    let (tx, rx) = mpsc::channel();
    let query_ws = ws.clone();
    std::thread::spawn(move || {
        let run = || -> Result<(Value, Value), String> {
            let mut reader = BufReader::new(output).lines();
            let mut request = |command: Value| -> Result<Value, String> {
                writeln!(input, "{command}").map_err(|e| e.to_string())?;
                if command.get("id").is_none() {
                    return Ok(Value::Null);
                }
                for line in reader.by_ref() {
                    let msg: Value = crate::strict_json::parse(&line.map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                    if msg["id"] == command["id"] {
                        if msg.get("error").is_some() {
                            return Err(format!("Codex probe failed: {}", msg["error"]));
                        }
                        return Ok(msg["result"].clone());
                    }
                }
                Err("Codex closed the connection before replying".into())
            };
            request(
                json!({"method":"initialize","id":1,"params":{"clientInfo":{"name":"guard_doctor","title":"Agents Lean","version":"1"},"capabilities":{"experimentalApi":true}}}),
            )?;
            request(json!({"method":"initialized","params":{}}))?;
            let hooks =
                request(json!({"method":"hooks/list","id":2,"params":{"cwds":[query_ws]}}))?;
            let config = if need_config {
                let response = request(
                    json!({"method":"config/read","id":3,"params":{"cwd":query_ws,"includeLayers":false}}),
                )?;
                response["config"].clone()
            } else {
                Value::Null
            };
            Ok((hooks, config))
        };
        let _ = tx.send(run());
    });
    let reply = rx.recv_timeout(Duration::from_secs(12));
    let _ = child.kill();
    let _ = child.wait();
    reply.map_err(|_| "Codex inventory timed out or disconnected")?
}

fn inspect_codex(
    workspace: &Path,
    kernel: &Path,
    overrides: &[String],
    home: Option<&Path>,
    local_only: bool,
) -> Result<Vec<String>, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let expected = format!(
        "{} codex-hook --workspace {} --kernel {}",
        shell_path(&exe),
        shell_path(workspace),
        shell_path(kernel)
    );
    let ws = workspace.canonicalize().map_err(|e| e.to_string())?;
    let (result, config) = inventory(&ws, overrides, home, local_only)?;
    let inherited = if local_only {
        inherited_servers(&config)?
    } else {
        Vec::new()
    };
    let hooks = result["data"][0]["hooks"]
        .as_array()
        .ok_or("Codex returned no inventory")?;
    let path = ws.join(".codex/hooks.json");
    for event in [
        "preToolUse",
        "postToolUse",
        "stop",
        "sessionStart",
        "preCompact",
    ] {
        let found: Vec<_> = hooks
            .iter()
            .filter(|h| {
                h["eventName"] == event
                    && h["sourcePath"] == json!(path)
                    && (h["command"] == expected || h["command"] == "agent-guard-proxy codex-hook")
            })
            .collect();
        if found.len() != 1 {
            return Err(format!(
                "Codex {event}: expected exactly one matching project hook. Check project trust and setup-codex."
            ));
        }
        let hook = found[0];
        if hook["enabled"] != true
            || hook["trustStatus"] != "trusted"
            || hook["async"] == true
            || (matches!(event, "preToolUse" | "postToolUse") && hook["matcher"] != ".*")
        {
            return Err(format!(
                "Codex {event} not active for all calls. Trust status {}. Inspect /hooks in Codex.",
                hook["trustStatus"]
            ));
        }
    }
    Ok(inherited)
}

/// Before opt-in, an absent file can be generated. Any existing settings
/// must match the generated pair, both at setup and on each supervised turn.
pub(crate) fn guard_files(
    workspace: &Path,
    kernel: &Path,
    may_create: bool,
) -> Result<String, String> {
    fn err(e: impl std::fmt::Display) -> String {
        e.to_string()
    }
    let dir = workspace.join(".codex");
    let file = dir.join("hooks.json");
    let config = dir.join("config.toml");
    if [&dir, &file, &config].iter().any(|p| p.is_symlink()) {
        return Err("Linked Codex settings cannot receive scoped approval".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let command = format!(
        "{} codex-hook --workspace {} --kernel {}",
        shell_path(&exe),
        shell_path(workspace),
        shell_path(kernel)
    );
    if ((!may_create || file.try_exists().map_err(err)?)
        && crate::strict_json::parse_bytes(&std::fs::read(&file).map_err(err)?).map_err(err)?
            != crate::cli_ux::merge_codex_hooks_json(None, &command)?)
        || ((!may_create || config.try_exists().map_err(err)?)
            && std::fs::read_to_string(&config).map_err(err)?
                != crate::cli_ux::merge_codex_config_toml(None))
    {
        return Err("Scoped approval requires exactly the generated Codex project files. Review other settings with /hooks and use ordinary codex-exec.".into());
    }
    Ok(command)
}

/// Approve the five generated hooks for this invocation only. A durable
/// operator preference does not remove file or live host checks.
pub(crate) fn isolated_approval(workspace: &Path, kernel: &Path) -> Result<Vec<String>, String> {
    let command = guard_files(workspace, kernel, false)?;
    let file = workspace.join(".codex/hooks.json");
    let (temp, _, _) = crate::codex_exec::local_socket()?;
    let home = temp.0.parent().unwrap().join("probe");
    std::fs::create_dir(&home).map_err(|e| e.to_string())?;
    let mut flags = vec![
        "-c".into(),
        format!(
            "projects={{{}={{trust_level=\"trusted\"}}}}",
            json!(workspace)
        ),
    ];
    let (discovered, _) = inventory(workspace, &flags, Some(&home), false)?;
    let found = discovered["data"][0]["hooks"]
        .as_array()
        .ok_or("Missing Codex hooks")?;
    let mut events = std::collections::BTreeSet::from([
        "sessionStart",
        "preCompact",
        "stop",
        "preToolUse",
        "postToolUse",
    ]);
    let mut state = Vec::new();
    let mut keys = std::collections::HashSet::new();
    for h in found {
        let event = h["eventName"].as_str().ok_or("Unknown Codex event")?;
        let key = h["key"].as_str().ok_or("No Codex hook identity")?;
        let hash = h["currentHash"].as_str().ok_or("No Codex hook digest")?;
        if !events.remove(event)
            || !keys.insert(key)
            || hash.is_empty()
            || key.is_empty()
            || h["sourcePath"] != json!(file)
            || h["command"] != command
            || h["enabled"] != true
            || h["async"] == true
            || (matches!(event, "preToolUse" | "postToolUse") && h["matcher"] != ".*")
        {
            return Err("Refusing approval for unexpected Codex project hooks".into());
        }
        state.push(format!("{}={{trusted_hash={}}}", json!(key), json!(hash)));
    }
    if !events.is_empty() {
        return Err("Codex did not discover all guard hooks".into());
    }
    flags.extend([
        "-c".into(),
        format!("hooks={{state={{{}}}}}", state.join(",")),
    ]);
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn effective_inventory_requires_positive_isolation_evidence() {
        let mut config = json!({
            "features":{"apps":false,"plugins":false,"multi_agent":false},
            "sandbox_workspace_write":{"network_access":false,"writable_roots":[]},
            "mcp_servers":{"extra.tool":{"enabled":true, "env":{"PRIVATE":"do not print"}},
                           "off":{"enabled":false}}
        });
        assert_eq!(
            inherited_servers(&config).unwrap(),
            vec![r#""extra.tool"={enabled=false}"#]
        );
        config["mcp_servers"]["extra.tool"]["enabled"] = json!(false);
        assert!(inherited_servers(&config).unwrap().is_empty());
        for v in [
            Value::Null,
            json!({"features":{}}),
            json!({"mcp_servers":{}}),
        ] {
            assert!(inherited_servers(&v).is_err());
        }
        config["sandbox_workspace_write"]["network_access"] = json!(true);
        assert!(inherited_servers(&config).is_err());
        config["sandbox_workspace_write"]["network_access"] = json!(false);
        config["features"]["apps"] = json!(true);
        assert!(inherited_servers(&config).is_err());
    }
}
