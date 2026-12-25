//! Validate an entire Codex patch before crediting any of its operations.
//! Only path names and digests enter the log. No file contents or patch text.
use crate::{
    adapters::{normalize_path_value, response_failed, response_succeeded},
    audit::sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Clone, Debug)]
struct Section<'a> {
    action: &'static str,
    path: &'a str,
    dest: Option<&'a str>,
    lines: Vec<&'a str>,
}

fn parse(input: &Value) -> Result<Vec<Section<'_>>, String> {
    let patch = if let Some(s) = input.as_str() {
        s
    } else {
        let mut candidates = ["patch", "command", "input", "raw_input", "diff"]
            .iter()
            .filter_map(|k| input.get(*k));
        let raw = candidates
            .next()
            .and_then(Value::as_str)
            .ok_or("Missing patch text")?;
        if candidates.next().is_some() {
            return Err("Conflicting patch fields".into());
        }
        raw
    };
    let mut lines = patch.trim_matches(['\r', '\n']).lines();
    if lines.next() != Some("*** Begin Patch") || lines.next_back() != Some("*** End Patch") {
        return Err("Missing patch boundary".into());
    }
    let mut sections: Vec<Section> = vec![];
    for line in lines {
        if let Some((action, path)) = [
            ("*** Add File: ", "Write"),
            ("*** Update File: ", "Edit"),
            ("*** Delete File: ", "Delete"),
        ]
        .iter()
        .find_map(|(header, op)| line.strip_prefix(header).map(|name| (*op, name)))
        {
            if path.trim().is_empty() || path.trim() != path {
                return Err("Empty or ambiguous patch path".into());
            }
            sections.push(Section {
                action,
                path,
                dest: None,
                lines: Vec::new(),
            });
        } else {
            let item = sections.last_mut().ok_or("Expected a patch file header")?;
            if let Some(dest) = line.strip_prefix("*** Move to: ") {
                if item.action != "Edit"
                    || item.dest.is_some()
                    || !item.lines.is_empty()
                    || dest.trim().is_empty()
                    || dest.trim() != dest
                {
                    return Err("Invalid patch move".into());
                }
                item.dest = Some(dest);
            } else if line.starts_with("*** ") && line != "*** End of File" {
                return Err("Unexpected patch directive".into());
            } else {
                item.lines.push(line);
            }
        }
    }
    if sections.is_empty() {
        return Err("Patch has no operations".into());
    }
    Ok(sections)
}

pub(crate) fn operations(input: &Value) -> Result<Vec<(&'static str, String)>, String> {
    let mut list = vec![];
    for s in parse(input)? {
        list.push((s.action, s.path.to_owned()));
        if let Some(dst) = s.dest {
            list.push(("Delete", s.path.to_owned()));
            list.push(("Write", dst.to_owned()));
        }
    }
    Ok(list)
}

#[derive(Debug, Serialize, Deserialize)]
struct Change {
    path: String,
    before: Option<String>,
    after: Option<String>,
    // A rename is reported either as a move to the destination or as D+A.
    moved_to: Option<String>,
}

fn path_in_workspace(raw: &str, base: &Path, ws: &Path) -> Result<String, String> {
    let p = normalize_path_value(raw, base, ws)?;
    if p.is_empty() || Path::new(&p).is_absolute() || p.contains('\0') {
        return Err("Patch path is outside the workspace".into());
    }
    let absolute = base.join(raw);
    if absolute.is_symlink() {
        return Err("Patch target cannot be a symbolic link".into());
    }
    Ok(p)
}

fn read(ws: &Path, p: &str) -> Result<Option<Vec<u8>>, String> {
    let full = ws.join(p);
    if path_in_workspace(p, ws, ws)? != p {
        return Err("Changed patch path".into());
    }
    match full.symlink_metadata() {
        Ok(m) if m.is_file() && m.len() <= 16 * 1024 * 1024 => {
            std::fs::read(full).map(Some).map_err(|e| e.to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err("Patch target must be a regular file up to 16 MiB".into()),
    }
}

fn joined(lines: &[&str]) -> String {
    if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    }
}

/// Compute a postimage from unambiguous context. Unsupported hunks stop
/// before dispatch rather than authorizing a weaker file-exists receipt.
fn update(original: &str, section: &Section<'_>) -> Result<String, String> {
    if section.lines.is_empty() && section.dest.is_some() {
        return Ok(original.into());
    }
    let mut lines = original.lines().collect::<Vec<_>>();
    let mut cursor = 0;
    let mut i = 0;
    while i < section.lines.len() {
        if let Some(anchor) = section.lines[i].strip_prefix("@@") {
            i += 1;
            let anchor = anchor.trim();
            if !anchor.is_empty() && !anchor.starts_with('-') {
                cursor += lines[cursor..]
                    .iter()
                    .position(|v| v.trim() == anchor)
                    .ok_or("Unmatched patch anchor")?
                    + 1;
            }
        }
        let mut from = vec![];
        let mut to = vec![];
        let mut eof = false;
        while i < section.lines.len() && !section.lines[i].starts_with("@@") {
            let line = section.lines[i];
            i += 1;
            if line == "*** End of File" {
                eof = true;
                break;
            }
            if let Some(line) = line.strip_prefix('-') {
                from.push(line)
            } else if let Some(line) = line.strip_prefix('+') {
                to.push(line)
            } else if let Some(line) = line
                .strip_prefix(' ')
                .or_else(|| line.is_empty().then_some(""))
            {
                from.push(line);
                to.push(line)
            } else {
                return Err("Invalid patch hunk".into());
            }
        }
        if from.is_empty() && to.is_empty() {
            return Err("Empty patch hunk".into());
        }
        let at = if from.is_empty() {
            lines.len()
        } else {
            let start = if eof {
                lines.len().saturating_sub(from.len()).max(cursor)
            } else {
                cursor
            };
            start
                + lines[start..]
                    .windows(from.len())
                    .position(|w| w == from)
                    .ok_or("Patch context does not match the preimage")?
        };
        cursor = at + to.len();
        lines.splice(at..at + from.len(), to);
    }
    let content = joined(&lines);
    if section.dest.is_none() && content == original {
        return Err("Patch has no verifiable change".into());
    }
    Ok(content)
}

pub(crate) fn plan(input: &Value, base: &Path, ws: &Path) -> Result<Value, String> {
    let mut touched = BTreeSet::new();
    let mut changes = vec![];
    for s in parse(input)? {
        let path = path_in_workspace(s.path, base, ws)?;
        if !touched.insert(path.clone()) {
            return Err("Duplicate patch path".into());
        }
        let bytes = read(ws, &path)?;
        let before = bytes.as_deref().map(sha256_hex);
        let mut change = Change {
            path,
            before,
            after: None,
            moved_to: None,
        };
        match (s.action, bytes) {
            ("Write", None) => {
                let lines = s
                    .lines
                    .iter()
                    .map(|l| l.strip_prefix('+').ok_or("Invalid added line"))
                    .collect::<Result<Vec<_>, _>>()?;
                change.after = Some(sha256_hex(joined(&lines).as_bytes()));
            }
            ("Delete", Some(_)) if s.lines.is_empty() => (),
            ("Edit", Some(data)) => {
                let text = std::str::from_utf8(&data).map_err(|_| "Expected UTF-8 patch target")?;
                let expected = sha256_hex(update(text, &s)?.as_bytes());
                if let Some(raw) = s.dest {
                    let dst = path_in_workspace(raw, base, ws)?;
                    if !touched.insert(dst.clone()) || read(ws, &dst)?.is_some() {
                        return Err("Patch destination already exists".into());
                    }
                    change.moved_to = Some(dst.clone());
                    changes.push(Change {
                        path: dst,
                        before: None,
                        after: Some(expected),
                        moved_to: None,
                    });
                } else {
                    change.after = Some(expected)
                }
            }
            _ => return Err("Patch action conflicts with the target's current state".into()),
        }
        changes.push(change);
    }
    Ok(json!(changes))
}

fn listed(text: &str, changes: &[Change], base: &Path, ws: &Path) -> Result<bool, String> {
    let raw = text.trim();
    let mut lines = raw.lines();
    if lines.next() != Some("Success. Updated the following files:") {
        return Ok(matches!(
            raw,
            "Applied patch"
                | "Applied patch."
                | "Successfully applied"
                | "Successfully applied patch."
        ));
    }
    let mut actual = BTreeSet::new();
    for row in lines {
        let (op, raw) = row.split_once(' ').ok_or("Missing patch action or path")?;
        if !matches!(op, "A" | "M" | "D") || !actual.insert((op, path_in_workspace(raw, base, ws)?))
        {
            return Err("Invalid patch receipt entries".into());
        }
    }
    let mut expected = BTreeSet::new();
    let mut moved = BTreeSet::new();
    let destinations: BTreeSet<_> = changes.iter().filter_map(|c| c.moved_to.as_ref()).collect();
    for change in changes {
        let op = if change.after.is_none() {
            "D"
        } else if change.before.is_none() {
            "A"
        } else {
            "M"
        };
        expected.insert((op, change.path.clone()));
        if let Some(dst) = &change.moved_to {
            moved.insert(("M", dst.clone()));
        } else if !destinations.contains(&change.path) {
            moved.insert((op, change.path.clone()));
        }
    }
    Ok(actual == expected || actual == moved)
}

pub(crate) fn verify(
    plan: &Value,
    raw: Option<&Value>,
    base: &Path,
    ws: &Path,
) -> Result<Value, String> {
    let changes: Vec<Change> =
        serde_json::from_value(plan.clone()).map_err(|_| "Missing patch plan")?;
    let raw = raw.ok_or("Missing patch receipt")?;
    let mut failed = response_failed(raw);
    let mut success = response_succeeded(Some(raw));
    if let Some(text) = raw
        .as_str()
        .or_else(|| raw.get("stdout").and_then(Value::as_str))
        .or_else(|| raw.get("output").and_then(Value::as_str))
    {
        let mut body = text.trim();
        if let Some(code) = body
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("Exit code: "))
        {
            let code = code
                .parse::<i32>()
                .map_err(|_| "Malformed patch exit code")?;
            failed |= code != 0;
            success |= code == 0;
            body = body
                .split_once("Output:\n")
                .map(|(_, s)| s.trim())
                .unwrap_or_else(|| body.split_once('\n').map(|(_, s)| s.trim()).unwrap_or(""));
        }
        if !failed && (!body.is_empty() || !success) {
            if !listed(body, &changes, base, ws)? {
                return Err("Patch result must identify the expected files and actions".into());
            }
            success = true;
        }
    }
    if !success && !failed {
        return Err("Explicit patch result required".into());
    }
    for c in changes {
        let actual = read(ws, &c.path)?.as_deref().map(sha256_hex);
        if actual != if failed { c.before } else { c.after } {
            return Err("Patch result disagrees with the expected filesystem state".into());
        }
    }
    Ok(
        json!({"success":!failed,"verifiedBy":"patch-postimage","planDigest":sha256_hex(plan.to_string().as_bytes())}),
    )
}
