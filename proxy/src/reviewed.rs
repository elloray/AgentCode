//! Bind the policy a user accepted at setup to future, independent sessions.
//! The record is operator state. It never lives in the editable project.
use crate::{
    audit,
    daemon::{self, FlockGuard},
    protocol::ProtocolSpec,
    strict_json,
};
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn path(workspace: &Path) -> Result<PathBuf, String> {
    Ok(daemon::runtime_base_dir()
        .join("reviewed")
        .join(format!("{}.json", daemon::workspace_id(workspace)?)))
}

fn identity(ws: &Path, spec: &ProtocolSpec) -> Result<Value, String> {
    Ok(json!({
        "kind":"agents-lean:reviewed-policy",
        "workspace":daemon::workspace_id(ws)?,
        "documentSha256":spec.document_sha256,
        "policyHash":spec.hash,
        "source":spec.source.file_name().and_then(|n|n.to_str()).ok_or("Unknown policy source")?,
    }))
}

fn key() -> Result<Vec<u8>, String> {
    audit::load_signing_key(None)?
        .ok_or_else(|| "Reviewed policy requires the original signing key".to_string())
}

/// Only the operator's signed record may choose a daily launcher.
/// A project cannot opt itself into hook trust or select an MCP command.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Launch {
    Coding,
    Mcp { file: PathBuf, sha256: String },
}

#[derive(Default)]
pub(crate) struct Approval<'a> {
    pub document: Option<&'a str>,
    pub service: Option<&'a str>,
    pub launch: Option<Launch>,
}

fn read(file: &Path) -> Result<Option<(Value, Option<Launch>)>, String> {
    if file.is_symlink() || file.parent().is_some_and(Path::is_symlink) {
        return Err("Refusing linked operator record".into());
    }
    let raw = match std::fs::read(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        other => other.map_err(err)?,
    };
    let record = strict_json::parse_bytes(&raw).map_err(err)?;
    let fields = record.get("reviewed").ok_or("Missing policy review")?;
    let expected = audit::hmac_sha256_hex(&key()?, fields.to_string().as_bytes());
    if !record["signature"]
        .as_str()
        .is_some_and(|s| audit::constant_time_eq_str(&expected, s))
    {
        return Err("Invalid operator policy record or signing key".into());
    }
    let mut identity = fields.clone();
    let launch = identity
        .as_object_mut()
        .ok_or("Malformed signed approval")?
        .remove("launch")
        .map(serde_json::from_value)
        .transpose()
        .map_err(err)?;
    Ok(Some((identity, launch)))
}

pub(crate) fn check(
    ws: &Path,
    spec: &ProtocolSpec,
    required: bool,
) -> Result<Option<Launch>, String> {
    match read(&path(ws)?)? {
        Some((fields, _)) if fields != identity(ws, spec)? => Err(format!(
            "Reviewed policy changed before dispatch. Current document SHA-256 {}. Review the change and run setup with the approved --expect-document value.",
            spec.document_sha256
        )),
        None if required => Err(
            "Missing reviewed workspace policy. Use setup --codex or setup --mcp-only with --write.".into()
        ),
        Some((_, launch)) => Ok(launch),
        None => Ok(None),
    }
}

pub(crate) fn install(
    ws: &Path,
    spec: &ProtocolSpec,
    approval: Approval<'_>,
    template: Option<&str>,
    connect: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let file = path(ws)?;
    // Resolve the nearest existing ancestor before creating operator files.
    let workspace = ws.canonicalize().map_err(err)?;
    let runtime = daemon::runtime_base_dir();
    if !runtime.is_absolute()
        || runtime
            .ancestors()
            .find(|p| p.exists())
            .and_then(|p| p.canonicalize().ok())
            .is_none_or(|p| p.starts_with(&workspace))
    {
        return Err("Select an absolute AGENT_GUARD_HOME outside the editable workspace".into());
    }
    if file.parent().is_some_and(Path::is_symlink) {
        return Err("Refusing linked review directory".into());
    }
    let _hold = FlockGuard::acquire(&file.with_extension("lock"))?;
    let prior = read(&file)?;
    let fields = identity(ws, spec)?;
    let previous = prior.as_ref().and_then(|(_, launch)| launch.as_ref());
    let launch = approval.launch.as_ref().or(previous);
    let unchanged = prior.as_ref().is_some_and(|(seen, _)| seen == &fields);
    if approval
        .document
        .is_some_and(|hash| hash != spec.document_sha256)
        || (prior.is_some() && (!unchanged || template.is_some()) && approval.document.is_none())
    {
        return Err("Review the change first. Pass the approved document SHA-256 to setup --expect-document.".into());
    }
    if let Some(Launch::Mcp { sha256, .. }) = &approval.launch {
        if approval.service.is_some_and(|hash| hash != sha256)
            || (previous.is_some() && previous != launch && approval.service.is_none())
        {
            return Err("Review the selected service and pass its approved SHA-256 to setup --expect-service.".into());
        }
    } else if previous.is_some() && previous != launch && approval.document.is_none() {
        return Err("Confirm changing the daily launcher with --expect-document.".into());
    }
    if let Some(text) = template {
        if audit::sha256_hex(text.as_bytes()) != spec.document_sha256 {
            return Err("Template differs from reviewed document".into());
        }
        let mut output = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&spec.source)
            .map_err(err)?;
        output.write_all(text.as_bytes()).map_err(err)?;
        output.sync_all().map_err(err)?;
    }
    let confirm = || {
        let current = crate::protocol::candidate_spec(ws, None)?.ok_or("Missing project policy")?;
        if identity(ws, &current)? != fields {
            return Err("Policy changed during setup".to_string());
        }
        Ok(())
    };
    confirm()?;
    connect()?;
    confirm()?;
    if unchanged && launch == previous {
        return Ok(());
    }
    let mut fields = fields;
    if let Some(launch) = launch {
        fields["launch"] = serde_json::to_value(launch).map_err(err)?;
    }
    let signature = audit::hmac_sha256_hex(&key()?, fields.to_string().as_bytes());
    let record = json!({"reviewed":fields,"signature":signature});
    let tmp = file.with_extension(format!("{}.tmp", std::process::id()));
    let mut handle = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(err)?;
    let result = (|| -> std::io::Result<()> {
        writeln!(handle, "{record}")?;
        handle.sync_all()?;
        std::fs::rename(&tmp, &file)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(err)?;
    check(ws, spec, true).map(|_| ())
}

/// Keep the day-to-day interface as small as a single goal. No configuration
/// overrides, arbitrary upstream flags or alternate service paths are accepted.
pub(crate) fn task(args: &[String]) -> Result<(), String> {
    let help = "Use task [--model MODEL] [--effort LEVEL] [--json] [--] GOAL";
    let (goal, opts) = args.split_last().ok_or(help)?;
    let opts = opts.strip_suffix(&["--".to_string()]).unwrap_or(opts);
    if goal.starts_with('-')
        || goal.trim().is_empty()
        || matches!(goal.as_str(), "review" | "resume" | "fork" | "help")
    {
        return Err(help.into());
    }
    let mut keys = std::collections::BTreeSet::new();
    let mut it = opts.iter();
    while let Some(key) = it.next() {
        if !keys.insert(key) {
            return Err(help.into());
        }
        match key.as_str() {
            "--model" | "--effort" => {
                it.next()
                    .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
                    .ok_or(help)?;
            }
            "--json" => (),
            _ => return Err(help.into()),
        }
    }
    let ws = std::env::current_dir()
        .map_err(err)?
        .canonicalize()
        .map_err(err)?;
    let spec = crate::protocol::load_spec(&ws, None)?.ok_or("Missing project policy")?;
    match check(&ws, &spec, true)? {
        Some(Launch::Coding) => {
            let kernel = daemon::resolve_kernel_binary(None, &ws)?;
            let mut options = opts.to_owned();
            for setting in ["features.memories=false", "analytics.enabled=false", "check_for_update_on_startup=false"] {
                options.extend(["-c".to_owned(), setting.to_owned()]);
            }
            options.push(goal.clone());
            crate::codex_exec::run(&ws, &kernel, &options, true)
        }
        Some(Launch::Mcp { file, .. }) => {
            let mut args = vec!["--service".to_owned(), file.to_str().ok_or("Invalid service path")?.to_owned()];
            args.extend_from_slice(opts);
            args.extend(["--".to_owned(), goal.clone()]);
            crate::codex_mcp::run(&args)
        }
        None => Err("Select a daily launcher in setup with --codex --trust-guard-hooks or --mcp-only --service FILE, then --write.".into()),
    }
}
