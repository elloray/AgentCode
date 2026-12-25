//! One native, read-only inspection. A grouped inspection is ineligible when
//! any rule can distinguish its individual operations (contracts::input_error).
//! Match the real command output to the literal files and ranges. Nonterminal
//! reads additionally need a complete byte partition and individual receipts.
use crate::audit::sha256_hex;
use crate::canonicalizer::{CanonicalAction, canonicalize_path};
use crate::safe_exec::{
    canonicalize_argv, canonicalize_shell_command, split_safe_argv, split_safe_pipe_stages,
};
use serde_json::{Value, json};
use std::path::Path;

const WIDTH: usize = 8;
const MAX_FILE: u64 = 512 * 1024;

// The only separators allowed here are literal sequential inspections.
// Reuse the normal command validator on every segment, including pipes.
fn segments(command: &str) -> Option<Vec<&str>> {
    if command.len() > 4096 || command.contains(['\r', '\0', '`', '$', '<', '>']) {
        return None;
    }
    let mut list = Vec::new();
    let mut quote = None;
    let mut start = 0;
    let mut chars = command.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\\' && quote != Some('\'') {
            return None;
        }
        if let Some(q) = quote {
            if q == c {
                quote = None;
            }
        } else if matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if matches!(c, ';' | '\n' | '&') {
            // Accept conditional sequencing only when every individual
            // invocation is a separately validated inspection. No OR,
            // backgrounding, redirection or executable side effects.
            if c == '&' && chars.next_if(|(_, x)| *x == '&').is_none() {
                return None;
            }
            let item = command[start..i].trim();
            if item.is_empty() || list.len() >= WIDTH - 1 {
                return None;
            }
            list.push(item);
            start = i + if c == '&' { 2 } else { 1 };
        }
    }
    let last = command[start..].trim();
    if quote.is_some() || last.is_empty() {
        return None;
    }
    list.push(last);
    Some(list)
}

fn parse(cmd: &str, ws: &Path) -> Option<Vec<Value>> {
    let chunks = segments(cmd)?;
    if chunks.len() == 1 && !cmd.trim_start().starts_with("cat ") {
        return None;
    }
    let root = canonicalize_path(ws, ws).ok()?;
    let mut parts = Vec::new();
    for chunk in chunks {
        let pipes = split_safe_pipe_stages(chunk).ok()?;
        let argv = split_safe_argv(pipes.first()?).ok()?;
        let (op, args) = argv.split_first()?;
        let actions = if op == "cat" && args.len() > 1 {
            if pipes.len() != 1
                || args.len() > WIDTH
                || args.iter().any(|a| a.starts_with('-') || a.is_empty())
            {
                return None;
            }
            args.iter()
                .map(|name| canonicalize_argv(&[op.clone(), name.clone()], ws, &[]))
                .collect::<Vec<_>>()
        } else {
            match op.as_str() {
                "cat" | "head" | "tail" | "sed" | "ls" | "grep" | "rg" | "wc" | "pwd" => (),
                "git" if args == ["status", "--short"] || args == ["diff", "--stat"] => (),
                _ => return None,
            }
            vec![canonicalize_shell_command(chunk, ws)]
        };
        for action in actions {
            if parts.len() >= WIDTH {
                return None;
            }
            let absolute = match action {
                CanonicalAction::FsRead { path } => path,
                CanonicalAction::GitRead { repo, .. } if matches!(op.as_str(), "pwd" | "git") => {
                    repo
                }
                _ => return None,
            };
            let relative = absolute.strip_prefix(root.as_slice())?.join("/");
            let path = ws.join(&relative);
            if !path.is_file()
                && !(path.is_dir() && matches!(op.as_str(), "ls" | "rg" | "git" | "pwd"))
            {
                return None;
            }
            let name = if relative.is_empty() { "." } else { &relative };
            parts.push(json!({"op":op,"path":name,"sha256":sha256_hex(chunk.as_bytes())}));
            let range = match (op.as_str(), args) {
                ("cat", names) if pipes.len() == 1 && names.iter().all(|n| !n.starts_with('-')) => {
                    Some((1, usize::MAX))
                }
                ("sed", [mode, expr, _]) if pipes.len() == 1 && mode == "-n" => {
                    let range = expr.strip_suffix('p')?;
                    let (a, b) = range.split_once(',').unwrap_or((range, range));
                    let start: usize = a.parse().ok()?;
                    let end: usize = b.parse().ok()?;
                    (start > 0 && end >= start).then_some((start, end))
                }
                _ => None,
            };
            if let Some((a, b)) = range {
                let item = parts.last_mut()?;
                item["first"] = json!(a);
                if b != usize::MAX {
                    item["last"] = json!(b);
                }
            }
        }
    }
    (parts.len() >= 2).then_some(parts)
}

pub(crate) fn project(cmd: &str, base: &Path, ws: &Path) -> Option<Value> {
    if base != ws {
        return None;
    }
    let parts = parse(cmd, ws)?;
    let path = parts.last()?["path"].as_str()?;
    Some(
        json!({"file_path":path, "codexInspection":serde_json::to_string(&parts).ok()?,
               "bulk_read":true,"metadata_only":true}),
    )
}

/// A bounded, regular-file snapshot. Do not follow a replacement link or
/// read through a device/FIFO when inspecting the same path a second time.
fn bytes_at(ws: &Path, name: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = ws.join(name);
    if !file.starts_with(ws) || file.canonicalize().ok()? != file || !file.is_file() {
        return None;
    }
    // O_NOFOLLOW_ANY | O_NONBLOCK on Darwin, O_NOFOLLOW | O_NONBLOCK
    // on Linux. Also verify the opened inode and all parent components.
    #[cfg(target_os = "macos")]
    let flags = 0x20000000 | 4;
    #[cfg(target_os = "linux")]
    let flags = 0x20000 | 0x800;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let flags: i32 = None?;
    use std::os::unix::fs::MetadataExt;
    let reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&file)
        .ok()?;
    let meta = reader.metadata().ok()?;
    if !meta.is_file()
        || meta.len() > MAX_FILE
        || meta.nlink() != 1
        || file.canonicalize().ok()? != file
    {
        return None;
    }
    let mut bytes = Vec::new();
    reader.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
    let after = file.symlink_metadata().ok()?;
    (bytes.len() as u64 == meta.len()
        && after.dev() == meta.dev()
        && after.ino() == meta.ino()
        && after.ctime() == meta.ctime()
        && after.ctime_nsec() == meta.ctime_nsec()
        && file.canonicalize().ok()? == file)
        .then_some(bytes)
}

fn inspect_part(ws: &Path, item: &Value) -> Option<(Vec<u8>, Value)> {
    let name = item["path"].as_str()?;
    let start = usize::try_from(item["first"].as_u64()?)
        .ok()?
        .checked_sub(1)?;
    let end = item["last"]
        .as_u64()
        .and_then(|b| usize::try_from(b).ok())
        .unwrap_or(usize::MAX);
    let source = bytes_at(ws, name)?;
    let bytes = source
        .split_inclusive(|c| *c == b'\n')
        .skip(start)
        .take(end.checked_sub(start)?)
        .flatten()
        .copied()
        .collect::<Vec<_>>();
    if bytes.is_empty() {
        return None;
    }
    let receipt = json!({"path":name,"bytes":bytes.len(),"sha256":sha256_hex(&bytes),
                       "source":sha256_hex(&source),"part":item});
    Some((bytes, receipt))
}

/// The parent is only a manifest. Give every confirmed read its own
/// receipt. Dynamic output (a listing, a search, a filter) is never credited.
/// Match contiguous deterministic ranges from either end of the actual
/// output. Never search the interior for a convenient substring.
pub(crate) fn evidence(cmd: &str, ws: &Path, output: &[u8]) -> Option<Value> {
    let parts = parse(cmd, ws)?;
    let mut ranges = vec![];
    let mut start = 0usize;
    let mut end = output.len();
    for (i, p) in parts.iter().enumerate() {
        let Some((bytes, mut proof)) = inspect_part(ws, p) else {
            break;
        };
        if !output[start..].starts_with(&bytes) {
            return None;
        }
        proof["index"] = json!(i);
        proof["offset"] = json!(start);
        start += bytes.len();
        ranges.push(proof);
    }
    let left = ranges.len();
    if left == parts.len() && start != end {
        return None;
    }
    for (i, p) in parts.iter().enumerate().skip(left).rev() {
        let Some((bytes, mut proof)) = inspect_part(ws, p) else {
            break;
        };
        if !output[start..end].ends_with(&bytes) {
            return None;
        }
        end -= bytes.len();
        proof["index"] = json!(i);
        proof["offset"] = json!(end);
        ranges.push(proof);
    }
    ranges[left..].reverse();
    (!ranges.is_empty()).then(|| json!({"ranges":ranges,"outputSha256":sha256_hex(output)}))
}

fn sub_id(item: &str, index: usize) -> String {
    format!("codex-inspect:{item}:{index}")
}
fn input_for(item: &str, index: usize, part: &Value) -> Value {
    json!({"file_path":part["path"],"inspectionParent":item,
           "inspectionIndex":index,"inspectionBinding":sha256_hex(part.to_string().as_bytes())})
}

/// The host re-reads independently verified ranges, one at a
/// time through normal Lean authorization. The native process still has one
/// command receipt. Verification I/O is never reported as a second model call.
pub(crate) fn confirm_ranges(
    ws: &Path,
    kernel: &Path,
    policy: Option<&Path>,
    session: Option<&str>,
    agent: Option<&str>,
    parent: &Value,
) -> Result<(), String> {
    use crate::protocol::{CallContext, Channel, post_commit_ex, pre_check_codex};
    let Some(ranges) = parent["inspection"]["ranges"].as_array() else {
        return Ok(());
    };
    let item = parent["codexItem"]
        .as_str()
        .ok_or("Missing inspection item")?;
    for proof in ranges {
        let index = index_of(proof)?;
        let id = sub_id(item, index);
        let input = input_for(item, index, proof);
        let ctx = CallContext {
            channel: Channel::Hook,
            agent_id: agent,
            tool_use_id: Some(&id),
            cwd: Some(ws),
            ..Default::default()
        };
        let allowed = pre_check_codex(
            ws,
            kernel,
            policy,
            session,
            "Read",
            &input,
            ctx.clone(),
            false,
        )?;
        if !allowed.is_some_and(|d| d.allow && d.issued) {
            return Err("Missing supervised inspection grant".into());
        }
        let ok = inspect_part(ws, &proof["part"]).is_some_and(|(_, mut check)| {
            check["index"] = json!(index);
            check["offset"] = proof["offset"].clone();
            check == *proof
        });
        let receipt = json!({"verifiedBy":"codex-inspection","ok":ok,"outputBytes":if ok{proof["bytes"].clone()}else{json!(0)},
                           "inspectionBinding":input["inspectionBinding"],"source":proof["source"]});
        let commit = post_commit_ex(
            ws,
            kernel,
            policy,
            session,
            "Read",
            &input,
            Some(&receipt),
            ctx,
        )?;
        if !ok || !commit.is_some_and(|e| e.ok) {
            return Err("Source changed during host inspection".into());
        }
    }
    Ok(())
}

pub(crate) fn is_confirmation(row: &Value) -> bool {
    row["channel"] == "hook"
        && row["toolUseId"]
            .as_str()
            .is_some_and(|s| s.starts_with("codex-inspect:"))
}

/// Reject unbound, reordered, replayed or missing range receipts. Partial
/// histories remain readable while a range check is in flight.
pub(crate) fn reconcile(entries: &[Value], terminal: bool) -> Result<(), String> {
    let mut expected: std::collections::VecDeque<(&str, usize, &Value)> =
        std::collections::VecDeque::new();
    for row in entries.iter().filter(|r| r["kind"] == "commit") {
        let event = &row["event"];
        let args = &event["call"]["args"];
        if is_confirmation(row) {
            let (item, index, proof): (&str, usize, &Value) = expected
                .pop_front()
                .ok_or("Unpaired inspection confirmation")?;
            let input = input_for(item, index, proof);
            if row["toolUseId"] != sub_id(item, index)
                || row.get("codexExec").is_some()
                || event["call"]["tool"] != "Read"
                || (terminal && event["ok"] != true)
                || args["path"] != proof["path"]
                || args["inspectionParent"] != item
                || args["inspectionIndex"] != index
                || args["inspectionBinding"] != input["inspectionBinding"]
                || (event["ok"] == true
                    && (event["out"]["verifiedBy"] != "codex-inspection"
                        || event["out"]["inspectionBinding"] != input["inspectionBinding"]
                        || event["out"]["source"] != proof["source"]
                        || event["out"]["outputBytes"] != proof["bytes"]
                        || row["fileSha256"] != proof["source"]))
            {
                return Err("Mismatched confirmed inspection range".into());
            }
            continue;
        }
        if !expected.is_empty() {
            return Err("Missing ordered inspection receipts".into());
        }
        let native = &row["codexExec"];
        let Some(inspection) = native.get("inspection") else {
            continue;
        };
        if row["channel"] != "hook"
            || event["ok"] != true
            || args["metadata_only"] != true
            || event["call"]["tool"] != "Read"
            || native["exit_code"] != 0
            || !digest(&inspection["outputSha256"])
        {
            return Err("Invalid supervised inspection".into());
        }
        let item = native["codexItem"]
            .as_str()
            .ok_or("Missing inspection item")?;
        let parts: Vec<Value> = serde_json::from_str(
            args["codexInspection"]
                .as_str()
                .ok_or("No inspection manifest")?,
        )
        .map_err(|e| e.to_string())?;
        let ranges = inspection["ranges"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= parts.len())
            .ok_or("Missing inspection ranges")?;
        let extent = native["outputBytes"].as_u64().ok_or("No output size")?;
        let mut next = 0;
        let mut offset = 0u64;
        let mut suffix = false;
        for proof in ranges {
            let index = index_of(proof)?;
            let pos = proof["offset"]
                .as_u64()
                .ok_or("Missing inspection offset")?;
            if !suffix && index > next && pos >= offset {
                suffix = true;
            } else if index != next || pos != offset {
                return Err("Noncontiguous inspection ranges".into());
            }
            let part = parts.get(index).ok_or("Invalid inspection index")?;
            if proof["part"] != *part
                || proof["path"] != part["path"]
                || !part["first"].is_u64()
                || !digest(&proof["source"])
                || !digest(&proof["sha256"])
            {
                return Err("Invalid inspection part identity".into());
            }
            offset = pos
                .checked_add(
                    proof["bytes"]
                        .as_u64()
                        .filter(|n| *n > 0 && *n <= MAX_FILE)
                        .ok_or("Invalid inspection range length")?,
                )
                .ok_or("Range overflow")?;
            next = index + 1;
            expected.push_back((item, index, proof));
        }
        if offset > extent
            || (suffix || next == parts.len()) && (next != parts.len() || offset != extent)
        {
            return Err("Unanchored inspection output".into());
        }
    }
    if terminal && !expected.is_empty() {
        return Err("Unconfirmed inspection ranges at Stop".into());
    }
    Ok(())
}

fn index_of(proof: &Value) -> Result<usize, String> {
    proof["index"]
        .as_u64()
        .and_then(|i| usize::try_from(i).ok())
        .ok_or_else(|| "No inspection index".to_owned())
}

fn digest(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspect_real_multifile_output_only_when_complete() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        for cmd in [
            "cat Cargo.toml; sed -n '1,2p' src/main.rs; cat Cargo.toml",
            "cat Cargo.toml && sed -n '1,2p' src/main.rs && cat Cargo.toml",
            "cat Cargo.toml src/main.rs Cargo.toml",
        ] {
            let actual = std::process::Command::new("/bin/sh")
                .args(["-c", cmd])
                .current_dir(&root)
                .output()
                .unwrap();
            assert!(actual.status.success() && actual.stderr.is_empty());
            let mut data = actual.stdout;
            let proof = evidence(cmd, &root, &data).unwrap();
            let prefix = proof["ranges"].as_array().unwrap();
            assert_eq!(prefix.len(), 3);
            assert_eq!(prefix[1]["path"], "src/main.rs");
            assert_eq!(
                prefix[1]["offset"],
                std::fs::metadata(root.join("Cargo.toml")).unwrap().len()
            );
            assert_eq!(proof["outputSha256"], sha256_hex(&data));
            assert!(evidence(cmd, &root, &data[1..]).is_none());
            data[1] ^= 1;
            assert!(evidence(cmd, &root, &data).is_none());
            data.pop();
            assert!(evidence(cmd, &root, &data).is_none());
        }
    }

    #[test]
    fn only_verified_ranges_earn_read_credit() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let data = std::fs::read(root.join("Cargo.toml")).unwrap();
        let cmd = "ls -la; cat src/main.rs Cargo.toml";
        let p = project(cmd, &root, &root).unwrap();
        assert_eq!(p["file_path"], "Cargo.toml");
        assert_eq!(
            crate::strict_json::parse(p["codexInspection"].as_str().unwrap())
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert!(evidence(cmd, &root, b"unrelated output").is_none());
        assert_eq!(p["metadata_only"], true);
        assert!(evidence(cmd, &root, &data).is_none());
        for command in [
            cmd,
            "cat Cargo.toml; cat src/main.rs; grep -inE 'name|edition' Cargo.toml",
            "cat Cargo.toml; ls -la; cat src/main.rs",
            "cat src/main.rs; cat Cargo.toml; sed -n '999999p' src/main.rs",
        ] {
            let actual = std::process::Command::new("/bin/sh")
                .args(["-c", command])
                .current_dir(&root)
                .output()
                .unwrap();
            assert!(actual.status.success() && actual.stderr.is_empty());
            let proof = evidence(command, &root, &actual.stdout).unwrap();
            let ranges = proof["ranges"].as_array().unwrap();
            assert_eq!(ranges.len(), 2, "{command}");
            assert!(ranges.iter().all(|p| p["part"]["op"] == "cat"));
            for p in ranges {
                let start = p["offset"].as_u64().unwrap() as usize;
                let end = start + p["bytes"].as_u64().unwrap() as usize;
                let raw = std::fs::read(root.join(p["path"].as_str().unwrap())).unwrap();
                assert_eq!(&actual.stdout[start..end], raw);
            }
        }
        let first = data.split_inclusive(|c| *c == b'\n').next().unwrap();
        assert!(evidence("ls; sed -n '1p' Cargo.toml", &root, first).is_some());
        assert_eq!(
            project(
                "ls; rg -n 'foo|bar' -g '*.rs' | head -40; git status --short",
                &root,
                &root
            )
            .unwrap()["metadata_only"],
            true
        );
        let mut query =
            project("ls -la; rg -n 'fn main' -g '*.rs' | head -40", &root, &root).unwrap();
        query["codexCommandHash"] = json!("a".repeat(64));
        let canonical = crate::adapters::build_canonical_call(
            "Read",
            &query,
            &root,
            &root,
            &crate::adapters::AdapterConfig::with_builtins(),
        );
        assert_eq!(canonical["args"]["path"], ".");
        assert_eq!(canonical["args"]["metadata_only"], true);
        for bad in [
            "cat Cargo.toml",
            "cat src/main.rs ../README.md",
            "cat Cargo.toml /etc/hosts",
            "ls; git diff",
            "ls; rm test",
            "ls; echo test",
            "ls; python3 -m unittest",
            "ls; cat Cargo.toml > out",
            "cat Cargo.toml $(pwd)",
            "ls; rg --pre cat hi",
            "ls & cat Cargo.toml",
            "ls &&& cat Cargo.toml",
            "ls || cat Cargo.toml",
            "ls && cat ../Cargo.toml",
            "cat Cargo.toml && git add Cargo.toml",
            "ls && cat Cargo.toml && rm Cargo.toml",
            "ls && python3 -m unittest",
            "ls; cat Cargo.toml | head src/main.rs",
            "ls; cd src; pwd",
            "ls; ls; ls; ls; ls; ls; ls; ls; ls",
        ] {
            assert!(project(bad, &root, &root).is_none(), "{bad}");
        }
    }
}
