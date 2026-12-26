//! Only the owner sees expected answers. Isolated subprocesses receive a
//! single source string and the minimum invocation, never an authority FD.
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PYTHON: &str = include_str!("../../../../scripts/l1_managed/case.py");
const PY_PROFILE: &str = include_str!("../../../../scripts/l1_managed/test.sb");
const CLANG_PROFILE: &str = include_str!("../../../../scripts/l1_managed/clangd.sb");

fn sandbox() -> Command {
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}

pub(super) fn python_command(inst: &Install<'_>) -> Result<Command> {
    let exe = inst.path("python_process")?;
    let runtime = inst
        .release
        .python
        .ancestors()
        .nth(4)
        .ok_or("unknown Python runtime")?;
    let mut cmd = sandbox();
    cmd.arg("-D")
        .arg(format!("PYTHON={}", exe.display()))
        .arg("-D")
        .arg(format!("RUNTIME={}", runtime.display()))
        .args(["-p", PY_PROFILE])
        .arg(exe)
        .args(["-I", "-B", "-S", "-X", "utf8", "-c", PYTHON]);
    Ok(cmd)
}

fn confined<T: Send + 'static>(
    owner: &Owner<'_>,
    tool: tools::Tool,
    task: impl FnOnce(UnixStream, PathBuf) -> Result<T> + Send + 'static,
) -> Result<T> {
    let launcher = owner
        .inst
        .launcher
        .as_ref()
        .ok_or("unconfined test launch")?;
    let (name, seconds, mb) = match tool {
        tools::Tool::Python => ("python_process", 5, 256),
        tools::Tool::Diagnostics => ("clangd", 15, 768),
        _ => return Err("invalid test tool".into()),
    };
    launcher.with_tool(tool, |pid, data, tmp| {
        let controls = owner.controls();
        owner.inst.bind(
            name,
            pid,
            false,
            &controls.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
        )?;
        let root = tmp.to_owned();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("owner-test".into())
            .spawn(move || {
                let _ = tx.send(task(data, root));
            })?;
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            ensure(Instant::now() < deadline, "test timeout")?;
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(data) => {
                    thread.join().map_err(|_| "test thread failed")?;
                    return data;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("test lost".into());
                }
                _ => {
                    if platform::limit_resident(pid, mb)?.is_none() {
                        // A completed helper can disappear just as the
                        // reader is decoding its last bytes. The launcher must
                        // still check its exact exit status before accepting.
                        let data =
                            rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))?;
                        thread.join().map_err(|_| "test thread failed")?;
                        return data;
                    }
                }
            }
        }
    })
}

fn python(owner: &Owner<'_>, source: &str, function: &str, args: &[Value]) -> Result<String> {
    let input = serde_json::to_vec(&json!([source, function, args]))?;
    confined(owner, tools::Tool::Python, move |mut data, _| {
        data.write_all(&input)?;
        data.shutdown(std::net::Shutdown::Write)?;
        let mut bytes = vec![];
        data.take(8193).read_to_end(&mut bytes)?;
        ensure(
            bytes.len() <= 8192 && bytes.pop() == Some(b'\n') && !bytes.contains(&b'\n'),
            "invalid test output",
        )?;
        Ok(serde_json::to_string(&decode::<Value>(&bytes)?)?)
    })
}

fn send(w: &mut UnixStream, mut v: Value) -> Result<()> {
    v["jsonrpc"] = json!("2.0");
    let bytes = serde_json::to_vec(&v)?;
    write!(w, "Content-Length: {}\r\n\r\n", bytes.len())?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

fn read(r: &mut BufReader<UnixStream>) -> Result<Value> {
    let mut header = String::new();
    Read::by_ref(r).take(64).read_line(&mut header)?;
    let len: usize = header
        .strip_prefix("Content-Length: ")
        .and_then(|v| v.strip_suffix("\r\n"))
        .ok_or("invalid LSP header")?
        .parse()?;
    ensure(
        (1..=1048576).contains(&len) && header == format!("Content-Length: {len}\r\n"),
        "oversized LSP message",
    )?;
    let mut sep = [0u8; 2];
    r.read_exact(&mut sep)?;
    ensure(&sep == b"\r\n", "invalid LSP separator")?;
    let mut data = vec![0u8; len];
    r.read_exact(&mut data)?;
    let msg: Value = decode(&data)?;
    ensure(
        msg["jsonrpc"] == "2.0" && msg.get("error").is_none(),
        "language service error",
    )?;
    Ok(msg)
}

fn project(params: &Value, uri: &str) -> Result<Vec<Value>> {
    ensure(
        params["uri"] == uri && params["version"].as_u64() == Some(1),
        "wrong document",
    )?;
    let (mut errors, mut other) = (vec![], vec![]);
    for row in params["diagnostics"]
        .as_array()
        .ok_or("no diagnostic list")?
    {
        let start = &row["range"]["start"];
        let line = start["line"].as_u64().ok_or("invalid line")?;
        let col = start["character"].as_u64().ok_or("invalid column")?;
        let severity = row
            .get("severity")
            .map_or(Some(1), Value::as_u64)
            .ok_or("invalid severity")?;
        ensure(
            line <= 32768 && col <= 32768 && (1..=4).contains(&severity),
            "invalid diagnostic",
        )?;
        let out = if severity == 1 {
            &mut errors
        } else {
            &mut other
        };
        if out.len() < 32 {
            out.push(json!({"line":line+1,"column":col+1,"error":severity==1}));
        }
    }
    errors.extend(other);
    errors.truncate(32);
    Ok(errors)
}

pub(super) fn clang_command(inst: &Install<'_>, tmp: &Path) -> Result<Command> {
    let exe = inst.path("clangd")?;
    let libs = exe.ancestors().nth(2).ok_or("invalid clangd")?.join("lib");
    let mut cmd = sandbox();
    for (name, path) in [("CLANGD", exe), ("LIBS", libs.as_path()), ("SCRATCH", tmp)] {
        cmd.arg("-D").arg(format!("{name}={}", path.display()));
    }
    cmd.args(["-p", CLANG_PROFILE])
        .arg(exe)
        .args([
            "--enable-config=0",
            "--background-index=0",
            "--clang-tidy=0",
            "--pch-storage=memory",
            "--limit-results=16",
            "-j=1",
        ])
        .arg(format!("--compile-commands-dir={}", tmp.display()))
        .current_dir(tmp)
        .env("HOME", tmp)
        .env("TMPDIR", tmp);
    Ok(cmd)
}

pub(super) fn diagnostics(owner: &Owner<'_>, key: &str, text: &str) -> Result<Vec<Value>> {
    validate_text(text)?;
    let ext = Path::new(key)
        .extension()
        .and_then(|s| s.to_str())
        .ok_or("missing extension")?;
    ensure(
        matches!(ext, "c" | "h" | "cpp" | "hpp"),
        "invalid file type",
    )?;
    let ext = ext.to_owned();
    let text = text.to_owned();
    confined(owner, tools::Tool::Diagnostics, move |mut input, tmp| {
        let out = input.try_clone()?;
        let base = format!("file://{}", tmp.display());
        let uri = format!("{base}/input.{ext}");
        let doc =
            json!({"uri":uri,"languageId":if ext=="c"{"c"}else{"cpp"},"version":1,"text":text});
        let mut output = BufReader::new(out);
        send(
            &mut input,
            json!({"id":1,"method":"initialize","params":{"processId":null,"rootUri":base,
            "capabilities":{"textDocument":{"publishDiagnostics":{"versionSupport":true}}},
            "initializationOptions":{"fallbackFlags":["-nostdinc","-fsyntax-only"]}}}),
        )?;
        let mut ready = false;
        for _ in 0..32 {
            let reply = read(&mut output)?;
            if reply["id"].as_u64() == Some(1) && reply["result"]["capabilities"].is_object() {
                ready = true;
                break;
            }
            ensure(reply.get("id").is_none(), "unexpected clangd request")?;
        }
        ensure(ready, "missing clangd initialization")?;
        send(&mut input, json!({"method":"initialized","params":{}}))?;
        send(
            &mut input,
            json!({"method":"textDocument/didOpen","params":{"textDocument":doc}}),
        )?;
        for _ in 0..64 {
            let row = read(&mut output)?;
            ensure(row.get("id").is_none(), "unexpected clangd request")?;
            if row["method"] == "textDocument/publishDiagnostics" {
                let projected = project(&row["params"], &uri)?;
                send(
                    &mut input,
                    json!({"method":"shutdown","id":2,"params":null}),
                )?;
                for _ in 0..32 {
                    let end = read(&mut output)?;
                    if let Some(id) = end.get("id") {
                        ensure(
                            id == 2
                                && end.get("result") == Some(&Value::Null)
                                && end.get("error").is_none(),
                            "clangd shutdown refused",
                        )?;
                        send(&mut input, json!({"method":"exit","params":null}))?;
                        return Ok(projected);
                    }
                }
                return Err("unconfirmed language server shutdown".into());
            }
        }
        Err("no diagnostics for this version".into())
    })
}

pub(super) fn execute(owner: &Owner<'_>, ctx: Value, id: &str) -> Result<Option<Value>> {
    let ticket = owner.head.ticket(id);
    let raw = serde_json::to_string(&ticket)?;
    let suite = &owner.origin.suite;
    let op = owner.inst.instruction(&json!(["run", [ctx, raw, suite]]))?;
    if op.is_null() {
        return Ok(None);
    }
    ensure(
        op == json!(["run", raw, suite]),
        "unexpected runner instruction",
    )?;
    let mut values = vec![];
    let deadline = Instant::now() + Duration::from_secs(40);
    for (i, c) in owner.origin.tests.iter().enumerate() {
        ensure(Instant::now() < deadline, "suite timeout")?;
        let source = |key: &str| {
            owner
                .head
                .objects
                .iter()
                .find(|o| o.key == key && o.text != VACANT)
                .map(|o| o.text.as_str())
        };
        let value = match c {
            Case::Text { .. } => Value::Null,
            Case::Python {
                key,
                function,
                args,
                ..
            } => {
                let Some(text) = source(key) else {
                    return Ok(None);
                };
                let observation = match python(owner, text, function, args) {
                    Ok(value) => value,
                    Err(_) => {
                        // Only the operator's diagnostic stream can see
                        // this fixed message. Never reflect program output.
                        eprintln!("isolated Python trial did not produce confirmed output");
                        return Ok(None);
                    }
                };
                json!([id, i, observation])
            }
            Case::Clangd { key } => {
                let Some(text) = source(key) else {
                    return Ok(None);
                };
                let issues = diagnostics(owner, key, text)?;
                let status = if issues.iter().any(|e| e["error"] == true) {
                    "errors"
                } else {
                    "clean"
                };
                json!([id, i, status])
            }
        };
        values.push(value);
    }
    Ok(Some(json!([ticket, values])))
}
