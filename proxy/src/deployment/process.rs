//! Two distinct, unnamed pipes. Only the worker gets the guest program.
//! The kernel receives normalized typed frames from the supervisor only.
use super::{Result, ensure, release::Release, schema::*};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

struct Pipe {
    child: Child,
    input: SyncSender<(Vec<u8>, bool)>,
    output: Receiver<Vec<u8>>,
    worker: bool,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Pipe {
    fn spawn(release: &Release, worker: bool, args: &[&std::ffi::OsStr]) -> Result<Self> {
        Self::start(release, worker, args, false)
    }

    fn start(
        release: &Release,
        worker: bool,
        args: &[&std::ffi::OsStr],
        isolated: bool,
    ) -> Result<Self> {
        let image = release.image(worker)?;
        let mut cmd = if isolated {
            let mut launcher = Command::new("/usr/bin/sandbox-exec");
            launcher
                .arg("-D")
                .arg(format!("KERNEL={}", image.path().display()))
                .arg("-p")
                .arg(include_str!("../../../scripts/l1_managed/owner-kernel.sb"))
                .arg(image.path());
            launcher
        } else {
            Command::new(image.path())
        };
        cmd.env_clear()
            .current_dir("/")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if worker {
            // Seatbelt disallows fstat on a write-only sink after confinement.
            // Use the canonical EOF/sink device and recheck all three FDs in C.
            let sink = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")?;
            cmd.env("JSC_useJIT", "0").stderr(sink);
        }
        let mut child = cmd.spawn()?;
        let mut stdin = child.stdin.take().ok_or("missing private input pipe")?;
        let mut stdout = BufReader::new(child.stdout.take().ok_or("missing private output pipe")?);
        let (input, rx) = sync_channel::<(Vec<u8>, bool)>(1);
        let (tx, output) = sync_channel(1);
        let pipe = Self {
            child,
            input,
            output,
            worker,
        };
        if isolated {
            super::owner::confined_image(pipe.child.id(), image.path(), false, &[])?;
        }
        release.running(&image, pipe.child.id(), worker)?;
        let limit = if worker { MAX_FRAME } else { MAX_WIRE };
        std::thread::Builder::new()
            .name("l1-pipe".into())
            .spawn(move || {
                while let Ok((msg, respond)) = rx.recv() {
                    if !msg.is_empty() && (stdin.write_all(&msg).is_err() || stdin.flush().is_err())
                    {
                        break;
                    }
                    let mut line = Vec::new();
                    if respond {
                        let result = Read::by_ref(&mut stdout)
                            .take(limit + 1)
                            .read_until(b'\n', &mut line);
                        if result.is_err() || line.len() as u64 > limit || line.pop() != Some(b'\n')
                        {
                            break;
                        }
                    }
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })?;
        Ok(pipe)
    }

    fn exchange(&self, mut msg: Vec<u8>, respond: bool) -> Result<Vec<u8>> {
        ensure(
            msg.len() as u64
                <= if self.worker {
                    1024 * 1024 - 1
                } else {
                    MAX_WIRE - 1
                },
            "oversized protocol input",
        )?;
        if !msg.is_empty() {
            msg.push(b'\n');
        }
        self.input
            .try_send((msg, respond))
            .map_err(|_| "private pipe unavailable")?;
        let origin = if self.worker {
            "isolated worker"
        } else {
            "Lean kernel"
        };
        self.output
            .recv_timeout(Duration::from_secs(8))
            .map_err(|e| format!("{origin} unavailable on its private pipe ({e})").into())
    }

    fn ask(&self, msg: &impl Serialize) -> Result<Vec<u8>> {
        self.exchange(serde_json::to_vec(msg)?, true)
    }
}

/// Fresh private pipes for every query. A planner never shares its
/// executable instance or its channel with the authority check.
pub(super) fn owner_query(release: &Release, mode: &str, input: &Value) -> Result<Value> {
    ensure(
        matches!(
            mode,
            "--l1-managed"
                | "--l1-owner"
                | "--l1-owner-inventory"
                | "--l1-owner-handles"
                | "--l1-owner-reconcile"
        ),
        "unsupported kernel entry",
    )?;
    let pipe = Pipe::start(release, false, &[mode.as_ref()], true)?;
    let raw = pipe.ask(input)?;
    let value: Value = decode(&raw)?;
    if mode == "--l1-owner" {
        ensure(
            serde_json::to_vec(&value)? == raw,
            "noncanonical instruction",
        )?;
    }
    Ok(value)
}

pub(super) struct Worker {
    pipe: Pipe,
    report: Value,
}

impl Worker {
    pub fn confine(
        release: &Release,
        file: &Path,
        control: &Path,
        artifact: &Path,
        git_config: Option<&Path>,
    ) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port().to_string();
        let manifest = release.root.join("manifest.json");
        let kernel = release.root.join("agent-guard-kernel");
        let mut args = vec![
            file.as_os_str(),
            control.as_os_str(),
            port.as_ref(),
            artifact.as_os_str(),
            manifest.as_os_str(),
            kernel.as_os_str(),
        ];
        if let Some(config) = git_config {
            args.push(config.as_os_str());
        }
        let pipe = Pipe::spawn(release, true, &args)?;
        let report: Value = decode(&pipe.exchange(Vec::new(), true)?)?;
        ensure(report == isolation(), "isolation probes failed")?;
        listener.set_nonblocking(true)?;
        ensure(
            listener
                .accept()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
            "worker reached the network canary",
        )?;
        Ok(Self { pipe, report })
    }

    pub fn load(&self, code: &str) -> Result<()> {
        self.pipe.exchange(serde_json::to_vec(code)?, false)?;
        Ok(())
    }

    pub fn next(&self, input: &Value) -> Result<Option<Guest>> {
        decode(&self.pipe.ask(input)?)
    }
}

pub(super) struct ClientEnvelope<'a> {
    pub min_id: u64,
    pub attempts: u64,
    pub raw: &'a str,
}

pub(super) struct Kernel(Pipe);

impl Kernel {
    pub fn start(release: &Release, worker: &Worker, setup: &Setup) -> Result<Self> {
        let pipe = Pipe::spawn(release, false, &["--l1-runtime".as_ref()])?;
        let measured = release.measurements(worker.pipe.child.id(), pipe.child.id())?;
        let raw = pipe.ask(&json!({"setup":setup,"isolation":worker.report,
            "observed":setup.files,"approved":release.approved,"measured":measured}))?;
        let report: Report = decode(&raw)?;
        ensure(report == Report::first(setup), "kernel bootstrap mismatch")?;
        Ok(Kernel(pipe))
    }

    pub fn checked(&self, state: &Report, actual: &[Object]) -> Result<()> {
        let raw = self.0.ask(&json!({"cmd":"inspect","observed":actual}))?;
        ensure(
            decode::<Report>(&raw)? == state.with_status("checked") && actual == state.files,
            "backend snapshot differs from authorized history",
        )
    }

    pub fn prepare(
        &self,
        setup: &Setup,
        prior: &Report,
        f: &Frame,
        actual: &[Object],
        client: Option<ClientEnvelope<'_>>,
    ) -> Result<Option<Report>> {
        let wire = json!({"cmd":"prepare","frame":f,"observed":actual});
        let raw = if let Some(env) = client {
            let payload = json!([f.port, env.min_id, env.attempts, env.raw, wire.to_string()]);
            self.0
                .exchange(format!("client {payload}").into_bytes(), true)?
        } else {
            self.0.ask(&wire)?
        };
        ensure(prior.files == actual, "precondition mismatch")?;
        if decode::<Value>(&raw)? == json!({"status":"denied"}) {
            return Ok(None);
        }
        let next: Report = decode(&raw)?;
        ensure(
            next == prior.issued(setup, f)?,
            "incorrect dispatch binding or postcondition",
        )?;
        Ok(Some(next))
    }

    pub fn confirm(
        &self,
        next: &Report,
        f: &Frame,
        actual: &[Object],
        tests: Option<u64>,
    ) -> Result<Report> {
        let mut message = json!({"cmd":"confirm","frame":f,"observed":actual});
        if let Some(count) = tests {
            message["tests"] = json!({"exit":0,"executed":count,"tested":next.files});
        }
        let raw = self.0.ask(&message)?;
        let report: Report = decode(&raw)?;
        ensure(
            report == next.with_status("confirmed") && next.files == actual,
            "kernel rejected real backend receipt",
        )?;
        Ok(report)
    }
}
